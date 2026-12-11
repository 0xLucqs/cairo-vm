use crate::{
    hint_processor::{
        builtin_hint_processor::{builtin_hint_processor_definition::HintProcessorData, hint_code},
        hint_processor_definition::RunHints,
    },
    serde::deserialize_program::OffsetValue,
    types::{exec_scope::ExecutionScopes, instruction::Register, relocatable::Relocatable},
    vm::vm_core::VirtualMachine,
    Felt252,
};

// Standard Cairo 0 squash_dict_inner loop: range-check the index delta, advance
// the access pointer, constrain the value chain and key, then branch on the hint.
// The final word, the relative branch displacement -11, is checked separately.
const WORDS_BEFORE_DISPLACEMENT: [u64; 12] = [
    0x480080007fff8000,
    0x482480017fff8000,
    1,
    0x484480017fff8000,
    3,
    0x48307fff7ffb8002,
    0x4000800180017ff9,
    0x4800800280018000,
    0x4001800080007ffa,
    0x482480017ffa8001,
    1,
    0xa0680017fff7ffd,
];
const CONTINUE_PC: usize = 11;
const CONTINUE_AP_ADVANCE: usize = 6;

#[derive(Default)]
pub(super) struct SquashLoops(Vec<usize>);

impl SquashLoops {
    pub(super) fn recognize(vm: &VirtualMachine, hints: &RunHints<'_>, stop: Relocatable) -> Self {
        let mut entries = Vec::new();
        let Some(program) = vm.segments.memory.data.first() else {
            return Self(entries);
        };
        for (start, range) in hints.static_ranges.iter().enumerate() {
            let Some((index, count)) = *range else {
                continue;
            };
            if count.get() != 1
                || !matches_hint(
                    hints,
                    index,
                    hint_code::SQUASH_DICT_INNER_CHECK_ACCESS_INDEX,
                    0,
                )
            {
                continue;
            }
            let end = start + WORDS_BEFORE_DISPLACEMENT.len();
            if stop.segment_index == 0 && (start..=end).contains(&stop.offset) {
                continue;
            }
            let Some(words) = program.get(start..=end) else {
                continue;
            };
            if !words
                .iter()
                .zip(WORDS_BEFORE_DISPLACEMENT)
                .all(|(cell, word)| cell.as_felt() == Some(Felt252::from(word)))
                || words[WORDS_BEFORE_DISPLACEMENT.len()].as_felt()
                    != Some(-Felt252::from(CONTINUE_PC))
            {
                continue;
            }
            let Some((tail, count)) = hints.range_for((0, start + CONTINUE_PC).into()) else {
                continue;
            };
            if count.get() == 1
                && matches_hint(
                    hints,
                    tail,
                    hint_code::SQUASH_DICT_INNER_CONTINUE_LOOP,
                    CONTINUE_AP_ADVANCE,
                )
                && (1..=WORDS_BEFORE_DISPLACEMENT.len()).all(|off| {
                    off == CONTINUE_PC || hints.range_for((0, start + off).into()).is_none()
                })
            {
                entries.push(start);
            }
        }
        Self(entries)
    }

    #[inline]
    pub(super) fn try_run(
        &self,
        vm: &mut VirtualMachine,
        scopes: &mut ExecutionScopes,
        hints: &RunHints<'_>,
    ) -> bool {
        if self.0.is_empty()
            || vm.get_pc().segment_index != 0
            || !self.0.contains(&vm.get_pc().offset)
            || !hints.extra_ranges.is_empty()
        {
            return false;
        }
        Self::run_at_entry(vm, scopes)
    }

    fn run_at_entry(vm: &mut VirtualMachine, scopes: &mut ExecutionScopes) -> bool {
        let Ok(vars) = scopes.get_local_variables_mut() else {
            return false;
        };
        // A caller can put arbitrary Rust values with observable destructors in
        // the scope. Leave their ordinary replacement point intact.
        if vars
            .get("new_access_index")
            .is_some_and(|v| !v.is::<Felt252>())
        {
            return false;
        }
        let Some(&current) = vars
            .get("current_access_index")
            .and_then(|v| v.downcast_ref::<Felt252>())
        else {
            return false;
        };
        let Some(indices) = vars
            .get_mut("current_access_indices")
            .and_then(|v| v.downcast_mut::<Vec<Felt252>>())
        else {
            return false;
        };
        let consumed = vm.try_squash_dict_rows(current, indices);
        if consumed == 0 {
            return false;
        }
        let remaining = indices.len() - consumed;
        let last = indices[remaining];
        indices.truncate(remaining);
        scopes.insert_value("new_access_index", last);
        scopes.insert_value("current_access_index", last);
        true
    }
}

fn matches_hint(hints: &RunHints<'_>, index: usize, code: &str, ap_advance: usize) -> bool {
    let Some(hint) = hints
        .datas
        .get(index)
        .and_then(|h| h.downcast_ref::<HintProcessorData>())
    else {
        return false;
    };
    if hint.code != code {
        return false;
    }
    let Some(binding) = hint.ids_data.get("loop_temps") else {
        return false;
    };
    matches!(
        binding.offset1,
        OffsetValue::Reference(Register::AP, 0, false, true)
    ) && matches!(binding.offset2, OffsetValue::Value(0))
        && !binding.inner_dereference
        && !binding.outer_dereference
        && binding.ap_tracking_data.as_ref().is_some_and(|tracking| {
            tracking.group == hint.ap_tracking.group
                && hint.ap_tracking.offset.checked_sub(tracking.offset) == Some(ap_advance)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cairo_run::Cairo0RunConfig,
        hint_processor::builtin_hint_processor::builtin_hint_processor_definition::BuiltinHintProcessor,
        types::{layout_name::LayoutName, program::Program},
        vm::{runners::cairo_runner::CairoRunner, vm_core::assert_same_state},
    };
    use std::num::NonZeroUsize;

    fn program() -> Program {
        Program::from_bytes(
            include_bytes!("../../../../../cairo_programs/dict_squash.json"),
            Some("main"),
        )
        .unwrap()
    }

    fn runner(program: &Program, trace_enabled: bool) -> (CairoRunner, Relocatable) {
        let config = Cairo0RunConfig {
            layout: LayoutName::all_cairo,
            trace_enabled,
            ..Default::default()
        }
        .run_config()
        .unwrap();
        let mut runner = CairoRunner::new(program, &config);
        let stop = runner.initialize(false).unwrap();
        (runner, stop)
    }

    fn hints<'a>(runner: &CairoRunner, program: &'a Program) -> RunHints<'a> {
        let data = &program.shared_program_data;
        RunHints::new(
            runner
                .get_hint_data(
                    &data.reference_manager,
                    &mut BuiltinHintProcessor::new_empty(),
                )
                .unwrap(),
            &data.hints_collection.hints_ranges,
        )
    }

    #[test]
    fn recognize_requires_both_exact_hints_and_no_interior_stop() {
        let program = program();
        let (runner, stop) = runner(&program, false);
        let mut hints = hints(&runner, &program);
        let entry = 99;
        assert_eq!(SquashLoops::recognize(&runner.vm, &hints, stop).0, [entry]);
        for offset in 0..=WORDS_BEFORE_DISPLACEMENT.len() {
            assert!(
                SquashLoops::recognize(&runner.vm, &hints, (0, entry + offset).into())
                    .0
                    .is_empty()
            );
        }
        let one = NonZeroUsize::new(1).unwrap();
        let (tail, _) = hints.range_for((0, entry + CONTINUE_PC).into()).unwrap();
        hints
            .extra_ranges
            .insert((0, entry + 1).into(), (tail, one));
        assert!(SquashLoops::recognize(&runner.vm, &hints, stop)
            .0
            .is_empty());
        hints.extra_ranges.clear();
        hints.extra_ranges.insert(
            (0, entry + CONTINUE_PC).into(),
            (tail, NonZeroUsize::new(2).unwrap()),
        );
        assert!(SquashLoops::recognize(&runner.vm, &hints, stop)
            .0
            .is_empty());
        hints.extra_ranges.clear();
        hints.datas[tail]
            .downcast_mut::<HintProcessorData>()
            .unwrap()
            .ap_tracking
            .offset += 1;
        assert!(SquashLoops::recognize(&runner.vm, &hints, stop)
            .0
            .is_empty());
    }

    #[test]
    fn failing_hint_after_a_committed_row_preserves_its_partial_scope_mutation() {
        use crate::vm::runners::cairo_runner::RunResources;
        let program = program();
        let (mut fast, stop) = runner(&program, true);
        let (mut scalar, _) = runner(&program, true);
        for r in [&mut fast, &mut scalar] {
            r.vm.trace = Some(Vec::with_capacity(4096).into());
            r.run_until_pc((0, 99).into(), &mut BuiltinHintProcessor::new_empty())
                .unwrap();
            for segment in &mut r.vm.segments.memory.data {
                segment.reserve(64);
            }
            r.vm.insert_value((r.vm.get_ap() + 7usize).unwrap(), Felt252::MAX)
                .unwrap();
        }
        let hints = hints(&fast, &program);
        let loops = SquashLoops::recognize(&fast.vm, &hints, stop);
        assert!(loops.try_run(&mut fast.vm, &mut fast.exec_scopes, &hints));
        assert_eq!(fast.vm.current_step - scalar.vm.current_step, 9);
        let expected = scalar
            .run_until_pc(
                stop,
                &mut BuiltinHintProcessor::new(Default::default(), RunResources::new(100)),
            )
            .unwrap_err();
        let actual = fast
            .run_until_pc(stop, &mut BuiltinHintProcessor::new_empty())
            .unwrap_err();
        assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
        assert_same_state(&fast.vm, &scalar.vm);
        assert_eq!(
            fast.exec_scopes
                .get_list::<Felt252>("current_access_indices")
                .unwrap(),
            scalar
                .exec_scopes
                .get_list::<Felt252>("current_access_indices")
                .unwrap()
        );
        for name in ["new_access_index", "current_access_index"] {
            assert_eq!(
                fast.exec_scopes.get::<Felt252>(name).unwrap(),
                scalar.exec_scopes.get::<Felt252>(name).unwrap()
            );
        }
    }

    #[test]
    fn repeated_key_commits_the_same_hint_state_and_can_resume_inside_the_loop() {
        let program = program();
        let entry = (0, 99).into();
        for traced in [false, true] {
            let (mut fast, stop) = runner(&program, traced);
            let (mut scalar, _) = runner(&program, traced);
            for r in [&mut fast, &mut scalar] {
                if traced {
                    r.vm.trace = Some(Vec::with_capacity(4096).into());
                }
                r.run_until_pc(entry, &mut BuiltinHintProcessor::new_empty())
                    .unwrap();
                for seg in &mut r.vm.segments.memory.data {
                    seg.reserve(64);
                }
            }
            let hints = hints(&fast, &program);
            let loops = SquashLoops::recognize(&fast.vm, &hints, stop);
            assert!(loops.try_run(&mut fast.vm, &mut fast.exec_scopes, &hints));
            let steps = fast.vm.current_step - scalar.vm.current_step;
            assert_eq!(steps, 27);
            scalar
                .run_for_steps(steps, &mut BuiltinHintProcessor::new_empty())
                .unwrap();
            assert_same_state(&fast.vm, &scalar.vm);
            for variable in ["current_access_index", "new_access_index"] {
                assert_eq!(
                    fast.exec_scopes.get::<Felt252>(variable).unwrap(),
                    scalar.exec_scopes.get::<Felt252>(variable).unwrap()
                );
            }
            assert_eq!(
                fast.exec_scopes
                    .get_list::<Felt252>("current_access_indices")
                    .unwrap(),
                scalar
                    .exec_scopes
                    .get_list::<Felt252>("current_access_indices")
                    .unwrap()
            );
            // Stop halfway through the next key. The runner must execute the
            // first hint and leave the continuation hint pending.
            let middle = (0, 99 + CONTINUE_PC).into();
            fast.run_until_pc(middle, &mut BuiltinHintProcessor::new_empty())
                .unwrap();
            while scalar.vm.get_pc() != middle {
                scalar
                    .run_for_steps(1, &mut BuiltinHintProcessor::new_empty())
                    .unwrap();
            }
            assert_same_state(&fast.vm, &scalar.vm);
            fast.run_until_pc(stop, &mut BuiltinHintProcessor::new_empty())
                .unwrap();
            scalar
                .run_until_pc(stop, &mut BuiltinHintProcessor::new_empty())
                .unwrap();
            assert_same_state(&fast.vm, &scalar.vm);
        }
    }
}
