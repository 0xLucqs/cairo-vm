//! Execute the repeated-key access loop of Cairo's squash_dict_inner. The runner
//! checks the thirteen code words, hint references and stop boundary before entry.
use super::VirtualMachine;
use crate::{
    math_utils::{felt_from_u32, small_signed_felt},
    types::relocatable::Relocatable,
    utils::from_relocatable_to_indexes,
    vm::{runners::builtin_runner::BuiltinRunner, vm_memory::memory::MemoryCell},
    Felt252,
};

const ROW_WORDS: usize = 13;
const STACK_CELLS: usize = 7;
// (PC offset, AP offset) before each instruction. FP stays fixed.
const TRACE: [(u32, u32); 9] = [
    (0, 0),
    (1, 1),
    (3, 2),
    (5, 3),
    (6, 4),
    (7, 4),
    (8, 5),
    (9, 5),
    (11, 6),
];
const OFFSET_LIMITS: (isize, isize) = (0x7ff9, 0x8002);

fn local_value(cell: MemoryCell) -> Option<MemoryCell> {
    let value = cell.local_value()?.into_value_cell();
    // Public raw constructors may contain unreduced Montgomery residues.
    const MODULUS: [u64; 4] = [(1_u64 << 59) + 17, 0, 0, 1];
    if value.as_felt().is_some_and(|felt| felt.to_raw() >= MODULUS) {
        return None;
    }
    Some(value)
}

fn access_index(index: &Felt252) -> Option<u32> {
    small_signed_felt(index)?.try_into().ok()
}

impl VirtualMachine {
    /// Consume validated rows from the tail, leaving the next row at its first
    /// hint when any bound, input or assertion requires ordinary execution.
    pub(crate) fn try_squash_dict_rows(
        &mut self,
        current: Felt252,
        remaining: &[Felt252],
    ) -> usize {
        self.squash_dict_rows(current, remaining).unwrap_or(0)
    }

    fn squash_dict_rows(&mut self, current: Felt252, remaining: &[Felt252]) -> Option<usize> {
        let pc = self.run_context.pc;
        let fp = self.run_context.fp;
        let initial_ap = self.run_context.ap;
        let memory = &mut self.segments.memory;
        if self.skip_instruction_execution
            || pc.segment_index != 0
            || fp < 6
            || initial_ap < fp
            || remaining.is_empty()
            || memory.has_validation_rule(1)
        {
            return None;
        }
        let end_pc = pc.offset.checked_add(ROW_WORDS)?;
        memory.data.first()?.get(pc.offset..end_pc)?;
        let stack = memory.data.get(1)?;
        let key = local_value(*stack.get(fp - 6)?)?;
        // The conditional jump reads this dummy op0 even though it doesn't use it.
        local_value(*stack.get(fp - 1)?)?;
        let mut previous = local_value(*stack.get(initial_ap - 3)?)?;
        let mut access = stack.get(initial_ap - 2)?.as_relocatable()?;
        let mut rc = stack.get(initial_ap - 1)?.as_relocatable()?;
        let rs = usize::try_from(rc.segment_index).ok()?;
        let (ds, _) = from_relocatable_to_indexes(access);
        let temporary = access.segment_index < 0;
        if rs < 2
            || (memory.has_validation_rule(rs) && !memory.has_builtin_range_check_rule(rs))
            || if temporary {
                memory.relocation_rules.contains_key(&ds)
            } else {
                ds < 2 || ds == rs || memory.has_validation_rule(ds)
            }
        {
            return None;
        }
        if self
            .builtin_runners
            .iter()
            .chain(&self.simulated_builtin_runners)
            .any(|b| {
                let base = b.base();
                base == 1
                    || (!temporary && base == ds)
                    || (base == rs
                        && !matches!(
                            b,
                            BuiltinRunner::RangeCheck(_) | BuiltinRunner::RangeCheck96(_)
                        ))
            })
        {
            return None;
        }

        // Leave allocation boundaries to ordinary execution, including the trace
        // change from compact program coordinates to full relocatable entries.
        let mut room = remaining
            .len()
            .min((stack.capacity().checked_sub(initial_ap)?) / STACK_CELLS)
            .min(memory.data.get(rs)?.capacity().checked_sub(rc.offset)?)
            .min((usize::MAX - self.current_step) / TRACE.len());
        if let Some(trace) = &self.trace {
            u32::try_from(end_pc - 1).ok()?;
            room = room
                .min((trace.capacity() - trace.len()) / TRACE.len())
                .min((u32::MAX as usize).checked_sub(initial_ap)? / STACK_CELLS);
        }
        let mut current = access_index(&current)?;
        let mut rows = 0;
        for next_index in remaining.iter().rev().take(room) {
            let ap = initial_ap + STACK_CELLS * rows;
            let Some(new_index) = access_index(next_index) else {
                break;
            };
            let Some(delta) = new_index.checked_sub(current).filter(|n| *n > 0) else {
                break;
            };
            let Some(stride) = delta.checked_mul(3) else {
                break;
            };
            let Some(next_offset) = access.offset.checked_add(stride as usize) else {
                break;
            };
            let dict = if temporary {
                &memory.temp_data
            } else {
                &memory.data
            };
            let Some([at_key, at_previous, at_next]) = dict
                .get(ds)
                .and_then(|seg| seg.get(next_offset..)?.get(..3))
            else {
                break;
            };
            if local_value(*at_key) != Some(key) || local_value(*at_previous) != Some(previous) {
                break;
            }
            let Some(next) = local_value(*at_next) else {
                break;
            };

            let next_access = Relocatable::from((access.segment_index, next_offset));
            let next_rc = Relocatable::from((rc.segment_index, rc.offset + 1));
            let minus_one = felt_from_u32(delta - 1);
            let outputs = [
                MemoryCell::new(minus_one.into()),
                MemoryCell::new(felt_from_u32(delta).into()),
                MemoryCell::new(felt_from_u32(stride).into()),
                MemoryCell::new(felt_from_u32(u32::from(rows + 1 < remaining.len())).into()),
                next,
                MemoryCell::new(next_access.into()),
                MemoryCell::new(next_rc.into()),
            ];
            let existing_rc = memory.data[rs]
                .get(rc.offset)
                .copied()
                .unwrap_or(MemoryCell::NONE);
            if existing_rc.is_some() && existing_rc.into_value_cell() != outputs[0] {
                break;
            }
            let stack = &memory.data[1];
            if stack[ap..]
                .iter()
                .zip(&outputs)
                .any(|(old, new)| old.is_some() && old.into_value_cell() != *new)
            {
                break;
            }

            // All operations below are now known to succeed. Insert exactly when
            // ASSERT_EQ deduces the RC operand, so an already present RC cell
            // retains its validation status. Stock RC and RC96 accept every u32.
            if existing_rc.is_none() {
                memory
                    .insert(rc, minus_one)
                    .expect("preflighted squash range check");
            }
            memory.data[rs][rc.offset].mark_accessed();
            let stack = &mut memory.data[1];
            if stack.len() < ap + STACK_CELLS {
                stack.resize(ap + STACK_CELLS, MemoryCell::NONE);
            }
            for (dest, new) in stack[ap..].iter_mut().zip(outputs) {
                if dest.is_none() {
                    *dest = new;
                }
                dest.mark_accessed();
            }
            let dict = if temporary {
                &mut memory.temp_data
            } else {
                &mut memory.data
            };
            for cell in &mut dict[ds][next_offset..next_offset + 3] {
                cell.mark_accessed();
            }
            if let Some(trace) = &mut self.trace {
                trace.push_program_rows_in_capacity(
                    TRACE
                        .into_iter()
                        .map(|(p, a)| (pc.offset as u32 + p, ap as u32 + a, fp as u32)),
                );
            }
            rows += 1;
            current = new_index;
            access = next_access;
            rc = next_rc;
            previous = next;
        }
        if rows != 0 {
            for cell in &mut memory.data[0][pc.offset..end_pc] {
                cell.mark_accessed();
            }
            let stack = &mut memory.data[1];
            for cell in &mut stack[initial_ap - 3..initial_ap] {
                cell.mark_accessed();
            }
            stack[fp - 6].mark_accessed();
            stack[fp - 1].mark_accessed();
            let (min, max) = self.rc_limits.unwrap_or(OFFSET_LIMITS);
            self.rc_limits = Some((min.min(OFFSET_LIMITS.0), max.max(OFFSET_LIMITS.1)));
            self.current_step += TRACE.len() * rows;
            self.run_context.ap += STACK_CELLS * rows;
            if rows == remaining.len() {
                self.run_context.pc.offset = end_pc;
            }
        }
        Some(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::{
        runners::builtin_runner::RangeCheckBuiltinRunner,
        vm_core::{fast_execution::tests::assert_same_state, VirtualMachineConfig},
        vm_memory::memory::ValidationRule,
    };

    // The loop at PC 99 in cairo_programs/dict_squash.json.
    const WORDS: [i128; ROW_WORDS] = [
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
        -11,
    ];
    const ENTRY: usize = 2;
    const AP: usize = 10;
    const FP: usize = 6;
    const RC: usize = 2;
    const DICT: isize = 3;

    fn fixture(trace: bool, temporary: bool) -> VirtualMachine {
        let mut vm = VirtualMachine::new(&VirtualMachineConfig {
            trace_enabled: trace,
            ..Default::default()
        });
        vm.add_memory_segment();
        vm.add_memory_segment();
        let mut rc = if temporary {
            BuiltinRunner::RangeCheck96(RangeCheckBuiltinRunner::new(None, true))
        } else {
            BuiltinRunner::RangeCheck(RangeCheckBuiltinRunner::new(None, true))
        };
        rc.initialize_segments(&mut vm.segments);
        rc.add_validation_rule(&mut vm.segments.memory);
        vm.builtin_runners.push(rc);
        let dict = if temporary {
            vm.add_temporary_segment()
        } else {
            vm.add_memory_segment()
        };
        for (i, word) in WORDS.into_iter().enumerate() {
            vm.insert_value((0, ENTRY + i).into(), Felt252::from(word))
                .unwrap();
        }
        let key = Felt252::from_hex_unchecked("0x47c15027ddba5c20597cb");
        vm.insert_value((1, FP - 6).into(), key).unwrap();
        vm.insert_value((1, FP - 1).into(), (0, ENTRY)).unwrap();
        vm.insert_value((1, AP - 3).into(), 14).unwrap();
        vm.insert_value((1, AP - 2).into(), dict).unwrap();
        vm.insert_value((1, AP - 1).into(), (RC as isize, 0))
            .unwrap();
        for (index, previous, next) in [(1usize, 14, 81), (3, 81, 92), (5, 92, 24)] {
            let at = (dict + 3 * index).unwrap();
            vm.insert_value(at, key).unwrap();
            vm.insert_value((at + 1usize).unwrap(), previous).unwrap();
            vm.insert_value((at + 2usize).unwrap(), next).unwrap();
        }
        // Use the ordinary engine at allocation boundaries. Fixtures allocate
        // space for three rows unless a test explicitly restricts the batch.
        vm.segments.memory.data[1].reserve(3 * STACK_CELLS);
        vm.segments.memory.data[RC].reserve(3);
        if trace {
            vm.trace = Some(Vec::with_capacity(3 * TRACE.len()).into());
        }
        vm.set_pc((0, ENTRY).into());
        vm.set_ap(AP);
        vm.set_fp(FP);
        vm
    }

    fn scalar_row(
        vm: &mut VirtualMachine,
        previous: u32,
        index: u32,
        more: bool,
    ) -> Result<(), crate::vm::errors::vm_errors::VirtualMachineError> {
        let ap = vm.run_context.ap;
        for (pc, _) in TRACE {
            assert_eq!(vm.get_pc(), (0, ENTRY + pc as usize).into());
            if pc == 0 {
                vm.insert_value(
                    (1, ap).into(),
                    Felt252::from(index) - Felt252::from(previous) - Felt252::ONE,
                )?;
            }
            if pc == 11 {
                vm.insert_value((1, ap + 3).into(), Felt252::from(u32::from(more)))?;
            }
            let instruction = vm.decode_current_instruction()?;
            vm.run_instruction(&instruction)?;
        }
        Ok(())
    }

    #[test]
    fn compares_completed_rows_and_partial_prefixes_to_scalar_execution() {
        let indices = [5u32.into(), 3u32.into(), 1u32.into()];
        for trace in [false, true] {
            for temporary in [false, true] {
                for count in 1..=indices.len() {
                    let make = || {
                        let mut vm = fixture(trace, temporary);
                        if count < indices.len() {
                            // Fail the next index's key constraint, without changing its inputs.
                            let ds = if temporary { 0 } else { DICT as usize };
                            let segments = if temporary {
                                &mut vm.segments.memory.temp_data
                            } else {
                                &mut vm.segments.memory.data
                            };
                            segments[ds][3 * [1, 3, 5][count]] = MemoryCell::new(0.into());
                        }
                        // A compatible prefilled stack slot and an RC cell present
                        // before validator installation are legal. The RC cell's
                        // validation bit must stay clear on a successful read.
                        vm.segments.memory.data[RC].push(MemoryCell::new(0.into()));
                        vm.insert_value((1, AP + 5).into(), (if temporary { -1 } else { DICT }, 3))
                            .unwrap();
                        vm
                    };
                    let (mut fast, mut scalar) = (make(), make());
                    assert_eq!(fast.try_squash_dict_rows(Felt252::ZERO, &indices), count);
                    let mut previous = 0;
                    for (i, index) in [1, 3, 5].into_iter().take(count).enumerate() {
                        scalar_row(&mut scalar, previous, index, i + 1 < indices.len()).unwrap();
                        previous = index;
                    }
                    assert_same_state(&fast, &scalar);
                }
            }
        }
    }

    #[test]
    fn resumes_scalar_at_the_failing_hint_or_instruction_after_a_prefix() {
        let indices = [3u32.into(), 1u32.into()];
        for trace in [false, true] {
            for case in 0..10 {
                let make = || {
                    let mut vm = fixture(trace, false);
                    match case {
                        0..=6 => vm
                            .insert_value((1, AP + STACK_CELLS + case).into(), 404)
                            .unwrap(),
                        7 => vm.insert_value((RC as isize, 1).into(), 404).unwrap(),
                        8 => {
                            vm.segments.memory.data[DICT as usize][9] = MemoryCell::new(404.into())
                        }
                        9 => {
                            vm.segments.memory.data[DICT as usize][10] = MemoryCell::new(404.into())
                        }
                        _ => unreachable!(),
                    }
                    vm
                };
                let (mut fast, mut scalar) = (make(), make());
                assert_eq!(
                    fast.try_squash_dict_rows(Felt252::ZERO, &indices),
                    1,
                    "case {case}"
                );
                scalar_row(&mut scalar, 0, 1, true).unwrap();
                assert_same_state(&fast, &scalar);
                let actual = scalar_row(&mut fast, 1, 3, false).unwrap_err();
                let expected = scalar_row(&mut scalar, 1, 3, false).unwrap_err();
                assert_eq!(
                    format!("{actual:?}"),
                    format!("{expected:?}"),
                    "case {case}"
                );
                assert_same_state(&fast, &scalar);
            }
        }
    }

    #[test]
    fn carries_relocatable_values_and_preserves_prior_offset_bounds() {
        let wide_pointer = MemoryCell::new((DICT, usize::MAX).into());
        let make = || {
            let mut vm = fixture(false, false);
            vm.segments.memory.data[DICT as usize][5] = wide_pointer;
            vm.segments.memory.data[DICT as usize][10] = wide_pointer;
            vm.rc_limits = Some((1, 65535));
            vm
        };
        let (mut fast, mut scalar) = (make(), make());
        assert_eq!(
            fast.try_squash_dict_rows(Felt252::ZERO, &[3u32.into(), Felt252::ONE]),
            2
        );
        scalar_row(&mut scalar, 0, 1, true).unwrap();
        scalar_row(&mut scalar, 1, 3, false).unwrap();
        assert_same_state(&fast, &scalar);
    }

    #[test]
    fn declines_before_observable_writes_or_custom_validators() {
        for case in 0..15 {
            let make = || {
                let mut vm = fixture(true, false);
                match case {
                    0 => vm.segments.memory.data[DICT as usize][4] = MemoryCell::new(0.into()),
                    1 => vm.segments.memory.data[DICT as usize][5] = MemoryCell::NONE,
                    2 => vm.insert_value((1, AP + 3).into(), 17).unwrap(),
                    3 => vm.insert_value((RC as isize, 0).into(), 17).unwrap(),
                    4..=6 => vm.segments.memory.add_validation_rule(
                        [RC, 1, DICT as usize][case - 4],
                        ValidationRule(Box::new(|_, _| panic!("speculative validator"))),
                    ),
                    7 => vm.current_step = usize::MAX - 4,
                    8 => vm.trace = Some(Vec::with_capacity(8).into()),
                    9 => vm.segments.memory.data[1].shrink_to_fit(),
                    10 => vm.skip_instruction_execution = true,
                    11 => {
                        vm.segments.memory.data[1][AP - 2] =
                            MemoryCell::new((RC as isize, 0).into())
                    }
                    12 => vm.segments.memory.data[1][FP - 1] = MemoryCell::NONE,
                    13 => {
                        vm.segments.memory.data[1][AP - 1] =
                            MemoryCell::new((RC as isize, usize::MAX).into())
                    }
                    14 => {
                        vm.segments.memory.data[DICT as usize][5] =
                            MemoryCell::new(Felt252::from_raw([(1_u64 << 59) + 18, 0, 0, 0]).into())
                    }
                    _ => unreachable!(),
                }
                vm
            };
            let (mut fast, scalar) = (make(), make());
            assert_eq!(
                fast.try_squash_dict_rows(Felt252::ZERO, &[Felt252::ONE]),
                0,
                "case {case}"
            );
            assert_same_state(&fast, &scalar);
        }
        let invalid = Felt252::from_raw([(1_u64 << 59) + 18, 0, 0, 0]);
        for (current, next) in [
            (Felt252::ONE, Felt252::ONE),
            (invalid, Felt252::ONE),
            (Felt252::ZERO, invalid),
        ] {
            let (mut fast, scalar) = (fixture(true, false), fixture(true, false));
            assert_eq!(fast.try_squash_dict_rows(current, &[next]), 0);
            assert_same_state(&fast, &scalar);
        }
    }
}
