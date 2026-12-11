use super::*;
use crate::{
    cairo_run::Cairo0RunConfig,
    hint_processor::hint_processor_definition::{HintExtension, HintProcessorLogic},
    serde::deserialize_program::{ApTracking, FlowTrackingData, HintParams},
    types::program::HintsCollection,
    utils::test_utils::*,
    vm::{errors::hint_errors::HintError, vm_core::assert_same_state},
};
use std::{cell::Cell, sync::Arc};

const PADDING: u64 = 0x10780017fff7fff;

#[test]
fn lazy_trace_relocation_and_shared_raw_reads_preserve_public_results() {
    let mut runner = runner(true);
    runner.run_for_steps(65, &mut Hints::default()).unwrap();
    assert!(runner.vm.trace.as_ref().unwrap().is_deferred());
    runner.vm.segments.compute_effective_sizes();
    assert_eq!(runner.get_execution_resources().unwrap().n_steps, 65);
    assert!(runner.vm.trace.as_ref().unwrap().is_deferred());
    runner.relocate(false, true).unwrap();
    assert!(runner.vm.trace.as_ref().unwrap().is_deferred());
    let relocated = runner.relocated_trace.clone().unwrap();
    assert_eq!(relocated.len(), 65);
    assert!(relocated.iter().all(|entry| *entry == relocated[0]));
    let first_pointer = runner.get_relocatable_trace().unwrap().as_ptr();
    assert_eq!(runner.get_relocatable_trace().unwrap().len(), 65);
    assert_eq!(
        runner.get_relocatable_trace().unwrap().as_ptr(),
        first_pointer
    );
    runner.vm.set_pc((0, 2).into());
    runner.vm.step_instruction().unwrap();
    assert_eq!(runner.get_relocatable_trace().unwrap().len(), 66);
    assert_eq!(
        runner.get_relocatable_trace().unwrap()[65].pc,
        (0, 2).into()
    );
    assert_eq!(runner.relocated_trace.as_ref().unwrap(), &relocated);
    assert!(matches!(
        runner.relocate_trace(&[1, 5]),
        Err(TraceError::AlreadyRelocated)
    ));
}

#[test]
fn lazy_trace_errors_do_not_materialize_and_can_be_retried() {
    let mut runner = runner(true);
    runner.vm.trace = Some(
        vec![TraceEntry {
            pc: (2, 0).into(),
            ap: 1,
            fp: 1,
        }]
        .into(),
    );
    runner.run_for_steps(33, &mut Hints::default()).unwrap();
    assert!(runner.vm.trace.as_ref().unwrap().is_deferred());
    assert!(matches!(
        runner.relocate_trace(&[1, 5]),
        Err(TraceError::NoRelocationFound)
    ));
    assert!(runner.relocated_trace.is_none());
    assert!(runner.vm.trace.as_ref().unwrap().is_deferred());
    runner.relocate_trace(&[1, 5, 9]).unwrap();
    assert!(runner.vm.trace.as_ref().unwrap().is_deferred());
    assert_eq!(runner.relocated_trace.as_ref().unwrap().len(), 34);
    assert_eq!(runner.relocated_trace.as_ref().unwrap()[0].pc, 9);
    assert_eq!(runner.get_relocatable_trace().unwrap()[0].pc, (2, 0).into());
}

#[test]
fn deferred_trace_continuation_preserves_failed_instruction_row() {
    let (mut fast, mut reference) = (runner(true), runner(true));
    fast.run_for_steps(33, &mut Hints::default()).unwrap();
    ordinary_steps(&mut reference, 33, &mut Hints::default()).unwrap();
    assert!(fast.vm.trace.as_ref().unwrap().is_deferred());
    for runner in [&mut fast, &mut reference] {
        runner.vm.delete_unaccessed((0, 3).into()).unwrap();
        runner.vm.insert_value((0, 3).into(), (1, 0)).unwrap();
        runner.vm.set_pc((0, 2).into());
    }
    let actual = fast.vm.step_instruction();
    let expected = reference.vm.step_instruction();
    assert!(matches!(actual, Err(VirtualMachineError::JumpRelNotInt)));
    assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
    assert_same_state(&fast.vm, &reference.vm);
    assert_eq!(fast.vm.current_step, 33);
    let trace = fast.get_relocatable_trace().unwrap();
    assert_eq!(trace.len(), 34);
    assert_eq!(trace[33].pc, (0, 2).into());
}

#[test]
fn deferred_trace_negative_prefix_preserves_relocation_error() {
    let mut runner = runner(true);
    runner.vm.trace = Some(
        vec![TraceEntry {
            pc: (-1, 0).into(),
            ap: 1,
            fp: 1,
        }]
        .into(),
    );
    runner.run_for_steps(33, &mut Hints::default()).unwrap();
    assert!(runner.vm.trace.as_ref().unwrap().is_deferred());
    assert!(matches!(
        runner.relocate_trace(&[1, 5]),
        Err(TraceError::MemoryError(
            MemoryError::AddressInTemporarySegment(-1)
        ))
    ));
    assert!(runner.vm.trace.as_ref().unwrap().is_deferred());
    assert!(runner.relocated_trace.is_none());
    assert_eq!(
        runner.get_relocatable_trace().unwrap()[0].pc,
        (-1, 0).into()
    );
}

#[derive(Default)]
struct Hints {
    compiled: Cell<usize>,
    executed: usize,
    consumed: Cell<usize>,
    decremented: usize,
    budget: Option<usize>,
    fail_at: Option<usize>,
    skip_at: Option<usize>,
}

impl ResourceTracker for Hints {
    fn consumed(&self) -> bool {
        self.consumed.set(self.consumed.get() + 1);
        self.budget.is_some_and(|budget| self.decremented >= budget)
    }

    fn consume_step(&mut self) {
        self.decremented += 1;
    }
}

impl HintProcessorLogic for Hints {
    fn compile_hint(
        &self,
        code: &str,
        _: &ApTracking,
        _: &HashMap<String, usize>,
        _: &[HintReference],
        _: &[String],
        _: Arc<HashMap<String, Felt252>>,
    ) -> Result<Box<dyn Any>, VirtualMachineError> {
        self.compiled.set(self.compiled.get() + 1);
        Ok(Box::new(code.to_owned()))
    }

    fn execute_hint(
        &mut self,
        vm: &mut VirtualMachine,
        _: &mut ExecutionScopes,
        _: &Box<dyn Any>,
    ) -> Result<(), HintError> {
        self.executed += 1;
        if self.fail_at == Some(self.executed) {
            return Err(HintError::CustomHint("padding test failure".into()));
        }
        if self.skip_at == Some(self.executed) {
            vm.skip_next_instruction_execution();
        }
        Ok(())
    }

    fn execute_hint_extensive(
        &mut self,
        vm: &mut VirtualMachine,
        scopes: &mut ExecutionScopes,
        data: &Box<dyn Any>,
    ) -> Result<HintExtension, HintError> {
        self.execute_hint(vm, scopes, data)?;
        if data.downcast_ref::<String>().unwrap() == "install" {
            return Ok(HashMap::from([(
                (0, 0).into(),
                vec![Box::new("count".to_owned()) as Box<dyn Any>],
            )]));
        }
        Ok(HintExtension::default())
    }
}

fn runner(trace: bool) -> CairoRunner {
    let program = program!(data = vec_data![(PADDING), (0), (PADDING), (0)],);
    let config = Cairo0RunConfig {
        proof_mode: true,
        trace_enabled: trace,
        ..Default::default()
    }
    .run_config()
    .unwrap();
    let mut runner = CairoRunner::new(&program, &config);
    runner.vm.add_memory_segment();
    runner.vm.add_memory_segment();
    runner
        .vm
        .load_data((0, 0).into(), &program.shared_program_data.data)
        .unwrap();
    runner.vm.insert_value((1, 0).into(), 7).unwrap();
    runner.vm.set_ap(1);
    runner.vm.set_fp(1);
    runner
}

fn add_hint(runner: &mut CairoRunner, pc: usize, code: &str) {
    let hint = HintParams {
        code: code.to_owned(),
        accessible_scopes: Vec::new(),
        flow_tracking_data: FlowTrackingData {
            ap_tracking: ApTracking::default(),
            reference_ids: HashMap::new(),
        },
    };
    let shared = Arc::make_mut(&mut runner.program.shared_program_data);
    shared.hints_collection =
        HintsCollection::new(&BTreeMap::from([(pc, vec![hint])]), shared.data.len()).unwrap();
}

fn ordinary_steps(
    runner: &mut CairoRunner,
    steps: usize,
    processor: &mut Hints,
) -> Result<(), VirtualMachineError> {
    let program = runner.program.clone();
    let mut hints = RunHints::new(
        runner.get_hint_data(&program.shared_program_data.reference_manager, processor)?,
        &program.shared_program_data.hints_collection.hints_ranges,
    );
    for remaining in (1..=steps).rev() {
        if runner.final_pc.as_ref() == Some(&runner.vm.get_pc()) {
            return Err(VirtualMachineError::EndOfProgram(remaining));
        }
        runner.vm.step(
            processor,
            &mut runner.exec_scopes,
            &mut hints,
            #[cfg(feature = "test_utils")]
            &runner.program.constants,
        )?;
    }
    Ok(())
}

fn compare_until_pc(
    mut fast: CairoRunner,
    mut reference: CairoRunner,
    target: Relocatable,
    budget: usize,
    fail_at: Option<usize>,
) {
    let processor = || Hints {
        budget: Some(budget),
        fail_at,
        ..Default::default()
    };
    let (mut actual_tracker, mut reference_tracker) = (processor(), processor());
    let actual = fast.run_until_pc(target, &mut actual_tracker);
    let program = reference.program.clone();
    let mut hints = RunHints::new(
        reference
            .get_hint_data(
                &program.shared_program_data.reference_manager,
                &mut reference_tracker,
            )
            .unwrap(),
        &program.shared_program_data.hints_collection.hints_ranges,
    );
    #[cfg(feature = "test_utils")]
    reference
        .vm
        .execute_before_first_step(&hints.datas)
        .unwrap();
    let expected = loop {
        if reference.vm.get_pc() == target {
            break Ok(());
        }
        if reference_tracker.consumed() {
            break Err(VirtualMachineError::UnfinishedExecution);
        }
        if let Err(error) = reference.vm.step(
            &mut reference_tracker,
            &mut reference.exec_scopes,
            &mut hints,
            #[cfg(feature = "test_utils")]
            &program.constants,
        ) {
            break Err(error);
        }
        reference_tracker.consume_step();
    };
    assert_eq!(
        format!("{actual:?}"),
        format!("{expected:?}"),
        "budget {budget}, target {target}"
    );
    assert_eq!(actual_tracker.compiled, reference_tracker.compiled);
    assert_eq!(actual_tracker.executed, reference_tracker.executed);
    assert_eq!(actual_tracker.consumed, reference_tracker.consumed);
    assert_eq!(actual_tracker.decremented, reference_tracker.decremented);
    assert_same_state(&fast.vm, &reference.vm);
}

#[test]
fn region_execution_matches_every_budget_prefix_and_callback() {
    let program = Program::from_bytes(
        include_bytes!("../../../../../cairo_programs/fibonacci.json"),
        Some("main"),
    )
    .unwrap();
    for trace_enabled in [false, true] {
        let config = Cairo0RunConfig {
            trace_enabled,
            ..Default::default()
        }
        .run_config()
        .unwrap();
        for budget in 0..=81 {
            let mut fast = CairoRunner::new(&program, &config);
            let mut reference = CairoRunner::new(&program, &config);
            let end = fast.initialize(false).unwrap();
            assert_eq!(end, reference.initialize(false).unwrap());
            compare_until_pc(fast, reference, end, budget, None);
        }
    }
}

#[test]
fn stock_and_callback_budgets_resume_at_the_same_dictionary_instruction() {
    use crate::hint_processor::builtin_hint_processor::builtin_hint_processor_definition::{
        BuiltinHintProcessor, HintFunc,
    };
    use std::rc::Rc;

    let program = Program::from_bytes(
        include_bytes!("../../../../../cairo_programs/dict_squash.json"),
        Some("main"),
    )
    .unwrap();
    for trace_enabled in [false, true] {
        let config = Cairo0RunConfig {
            layout: crate::types::layout_name::LayoutName::all_cairo,
            trace_enabled,
            ..Default::default()
        }
        .run_config()
        .unwrap();
        let mut fast = CairoRunner::new(&program, &config);
        let mut reference = CairoRunner::new(&program, &config);
        let end = fast.initialize(false).unwrap();
        assert_eq!(end, reference.initialize(false).unwrap());
        for budget in [0, 1, 2, 7, 11, 32, 63, 24, 9, 1, 511, 4096] {
            let make = || BuiltinHintProcessor::new(HashMap::new(), RunResources::new(budget));
            let (mut counter, mut callbacks) = (make(), make());
            callbacks.add_hint(
                "unused override".into(),
                Rc::new(HintFunc(Box::new(|_, _, _, _, _| unreachable!()))),
            );
            assert!(callbacks.block_step_budget().is_none());
            let start = fast.vm.current_step;
            let actual = fast.run_until_pc(end, &mut counter);
            let expected = reference.run_until_pc(end, &mut callbacks);
            assert_eq!(
                format!("{actual:?}"),
                format!("{expected:?}"),
                "budget {budget}"
            );
            assert_eq!(counter.get_n_steps(), callbacks.get_n_steps());
            assert_eq!(
                counter.get_n_steps(),
                Some(budget - (fast.vm.current_step - start))
            );
            assert_same_state(&fast.vm, &reference.vm);
        }
        assert_eq!(fast.vm.get_pc(), end);
    }
}

#[test]
fn region_boundaries_preserve_targets_hint_extensions_and_failure_effects() {
    // Jump from PC 2 to PC 0, where a dynamic hint installed at PC 2 can observe every step.
    for install in [false, true] {
        for target in [(0, 0), (0, 2), (2, 0)] {
            for fail_at in [None, Some(3)] {
                let mut fast = runner(true);
                let mut reference = runner(true);
                for runner in [&mut fast, &mut reference] {
                    runner.vm.delete_unaccessed((0, 3).into()).unwrap();
                    runner
                        .vm
                        .insert_value((0, 3).into(), -Felt252::from(2))
                        .unwrap();
                    runner.vm.set_pc((0, 2).into());
                    if install {
                        add_hint(runner, 2, "install");
                    }
                }
                compare_until_pc(fast, reference, target.into(), 5, fail_at);
            }
        }
    }
}

#[test]
fn region_execution_preserves_skips_and_shortened_program_errors() {
    for shorten in [false, true] {
        let (mut fast, mut reference) = (runner(true), runner(true));
        for runner in [&mut fast, &mut reference] {
            runner.vm.set_pc((0, 2).into());
            runner.vm.step_instruction().unwrap();
            if shorten {
                runner.vm.segments.memory.data[0].truncate(2);
            } else {
                runner.vm.set_pc((0, 0).into());
                runner.vm.skip_next_instruction_execution();
            }
        }
        compare_until_pc(fast, reference, (2, 0).into(), 5, None);
    }
}

#[cfg(feature = "test_utils")]
#[test]
fn region_execution_preserves_hook_order_and_post_step_failures() {
    use crate::vm::hooks::Hooks;
    use std::sync::Mutex;
    let (mut fast, mut reference) = (runner(true), runner(true));
    let logs = [
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    ];
    for (runner, log) in [(&mut fast, &logs[0]), (&mut reference, &logs[1])] {
        let (first, pre, post) = (Arc::clone(log), Arc::clone(log), Arc::clone(log));
        runner.set_vm_hooks(Box::new(Hooks::new(
            Some(Arc::new(move |vm, _| {
                first.lock().unwrap().push(("before", vm.current_step));
                Ok(())
            })),
            Some(Arc::new(move |vm, _, _, _, _| {
                pre.lock().unwrap().push(("pre", vm.current_step));
                Ok(())
            })),
            Some(Arc::new(move |vm, _, _, _, _| {
                post.lock().unwrap().push(("post", vm.current_step));
                if vm.current_step == 3 {
                    return Err(VirtualMachineError::Unexpected);
                }
                Ok(())
            })),
        )));
    }
    compare_until_pc(fast, reference, (2, 0).into(), 10, None);
    let observed = logs[0].lock().unwrap();
    assert_eq!(*observed, *logs[1].lock().unwrap());
    assert_eq!(
        *observed,
        [
            ("before", 0),
            ("pre", 0),
            ("post", 1),
            ("pre", 1),
            ("post", 2),
            ("pre", 2),
            ("post", 3)
        ]
    );
}

fn compare(configure: impl Fn(&mut CairoRunner, &mut Hints), steps: usize, trace: bool) {
    let (mut fast, mut reference) = (runner(trace), runner(trace));
    let (mut hints, mut reference_hints) = (Hints::default(), Hints::default());
    configure(&mut fast, &mut hints);
    configure(&mut reference, &mut reference_hints);
    let actual = fast.run_for_steps(steps, &mut hints);
    let expected = ordinary_steps(&mut reference, steps, &mut reference_hints);
    assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
    assert_same_state(&fast.vm, &reference.vm);
    assert_eq!(hints.compiled, reference_hints.compiled);
    assert_eq!(hints.executed, reference_hints.executed);
    assert_eq!(hints.consumed.get(), 0);
    assert_eq!(reference_hints.consumed.get(), 0);
    assert_eq!(hints.decremented, 0);
    assert_eq!(reference_hints.decremented, 0);
    assert_eq!(
        fast.vm.trace.as_ref().map(|trace| trace.capacity()),
        reference.vm.trace.as_ref().map(|trace| trace.capacity())
    );
    if actual.is_ok() {
        fast.relocate(false, trace).unwrap();
        reference.relocate(false, trace).unwrap();
        assert_eq!(fast.relocated_trace, reference.relocated_trace);
    }
}

#[test]
fn padding_matches_every_short_prefix_and_trace_growth() {
    for trace in [false, true] {
        for steps in (0..=65).chain([257, 1025]) {
            compare(|_, _| {}, steps, trace);
            compare(
                |runner, _| {
                    runner.vm.step_instruction().unwrap();
                    runner.vm.current_step = 17;
                },
                steps,
                trace,
            );
        }
    }
}

#[test]
fn padding_preserves_hints_compilation_skips_and_errors() {
    for trace in [false, true] {
        for steps in [0, 1, 2, 4, 33] {
            compare(|r, _| add_hint(r, 2, "unvisited"), steps, trace);
            compare(|r, _| add_hint(r, 0, "count"), steps, trace);
            compare(
                |r, h| {
                    add_hint(r, 0, "count");
                    h.fail_at = Some(3);
                },
                steps,
                trace,
            );
            compare(
                |r, h| {
                    add_hint(r, 0, "count");
                    h.skip_at = Some(3);
                },
                steps,
                trace,
            );
            compare(|r, _| r.vm.skip_next_instruction_execution(), steps, trace);
            compare(|r, _| r.final_pc = Some((0, 0).into()), steps, trace);
            compare(
                |r, _| {
                    r.vm.delete_unaccessed((0, 1).into()).unwrap();
                    r.vm.insert_value((0, 1).into(), 2).unwrap();
                    r.final_pc = Some((0, 2).into());
                },
                steps,
                trace,
            );
            compare(
                |r, _| {
                    r.vm.delete_unaccessed((0, 1).into()).unwrap();
                    r.vm.insert_value((0, 1).into(), (1, 0)).unwrap();
                },
                steps,
                trace,
            );
            compare(
                |r, _| {
                    r.vm.delete_unaccessed((1, 0).into()).unwrap();
                },
                steps,
                trace,
            );
        }
    }
}

#[test]
fn padding_preserves_runtime_hints_and_cached_instruction_replacement() {
    compare(
        |r, _| {
            r.vm.delete_unaccessed((0, 3).into()).unwrap();
            r.vm.insert_value((0, 3).into(), -Felt252::from(2)).unwrap();
            r.vm.set_pc((0, 2).into());
            add_hint(r, 2, "install");
        },
        33,
        true,
    );
    compare(
        |r, _| {
            r.vm.step_instruction().unwrap();
            let mut replacement = runner(true).vm.segments.memory;
            replacement.delete_unaccessed((0, 0).into()).unwrap();
            replacement
                .insert((0, 0).into(), Felt252::from(0x40780017fff7fffu64))
                .unwrap();
            r.vm.segments.memory = replacement;
        },
        33,
        true,
    );
}

#[cfg(feature = "test_utils")]
#[test]
fn padding_preserves_every_hook_and_post_failure_state() {
    use crate::vm::hooks::Hooks;
    use std::sync::Mutex;
    for fail in [false, true] {
        let (mut fast, mut reference) = (runner(true), runner(true));
        let logs: Vec<_> = (0..2).map(|_| Arc::new(Mutex::new(Vec::new()))).collect();
        for (runner, log) in [(&mut fast, &logs[0]), (&mut reference, &logs[1])] {
            let pre = Arc::clone(log);
            let post = Arc::clone(log);
            runner.set_vm_hooks(Box::new(Hooks::new(
                None,
                Some(Arc::new(move |vm, _, _, _, _| {
                    pre.lock().unwrap().push((false, vm.current_step));
                    Ok(())
                })),
                Some(Arc::new(move |vm, _, _, _, _| {
                    post.lock().unwrap().push((true, vm.current_step));
                    if fail && vm.current_step == 3 {
                        return Err(VirtualMachineError::Unexpected);
                    }
                    Ok(())
                })),
            )));
        }
        let actual = fast.run_for_steps(33, &mut Hints::default());
        let expected = ordinary_steps(&mut reference, 33, &mut Hints::default());
        assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
        assert_same_state(&fast.vm, &reference.vm);
        assert_eq!(*logs[0].lock().unwrap(), *logs[1].lock().unwrap());
        assert_eq!(logs[0].lock().unwrap().len(), if fail { 6 } else { 66 });
    }
}
