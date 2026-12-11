//! Compile long runs of assertions into a tape with statically resolved stack
//! offsets and trace coordinates. Each row proves its own memory effects before
//! committing. A guard failure publishes the completed prefix and leaves the
//! failing instruction to the operand solver.

use super::{add, arithmetic_felt, CachedInstruction, ExecutionKind, VirtualMachine};
use crate::{
    hint_processor::hint_processor_definition::RunHints,
    types::{
        instance_definitions::bitwise_instance_def::{CELLS_PER_BITWISE, INPUT_CELLS_PER_BITWISE},
        instruction::{Op1Addr, Register},
        relocatable::Relocatable,
    },
    vm::{
        runners::builtin_runner::BuiltinRunner,
        vm_memory::memory::{Memory, MemoryCell},
    },
};

const MIN_ROWS: usize = 16;
const MAX_ROWS: usize = 512;
const MAX_TAPES: usize = 64;
const STACK: usize = 1;

#[cfg(test)]
std::thread_local!(pub(super) static EXECUTED_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

#[derive(Clone, Copy)]
pub(super) struct Entry {
    tape: u16,
    row: u16,
}

#[derive(Clone, Copy)]
struct StackSlot {
    register: Register,
    offset: i16,
}

impl StackSlot {
    fn resolve(self, ap: usize, fp: usize) -> Option<usize> {
        let base = match self.register {
            Register::AP => ap,
            Register::FP => fp,
        };
        base.checked_add_signed(isize::from(self.offset))
    }
}

enum Source {
    Stack(StackSlot),
    Literal,
    Indirect(i16),
}

#[derive(Clone, Copy)]
enum Operation {
    Copy,
    Add,
    Mul,
    Sub,
    IndirectEquality,
}

struct Row {
    pc: usize,
    ap_delta: u16,
    operation: Operation,
    dst: StackSlot,
    left: StackSlot,
    right: Source,
    limits: (u16, u16),
}

pub(super) struct Tape {
    rows: Vec<Row>,
    end: usize,
    ap_increment: u16,
    // Instructions in this prefix have already contributed code access bits
    // and range-check bounds during this run_until_pc invocation.
    recorded: usize,
}

impl Entry {
    pub(super) fn find(
        tapes: &mut Vec<Tape>,
        vm: &VirtualMachine,
        start: usize,
        stop: Relocatable,
        hints: &RunHints<'_>,
    ) -> Option<Self> {
        for (index, tape) in tapes.iter().enumerate() {
            if (tape.rows[0].pc..tape.end).contains(&start) {
                let row = tape.rows.binary_search_by_key(&start, |r| r.pc).ok()?;
                return Some(Self {
                    tape: index as u16,
                    row: row as u16,
                });
            }
        }
        let first = vm.instruction_cache.get(start)?.as_ref()?;
        if tapes.len() >= MAX_TAPES || first.op1_addr != Op1Addr::Op0 {
            return None;
        }
        let mut rows = Vec::new();
        let mut indirect = 0;
        let mut pc = start;
        let mut ap_delta = 0;
        while rows.len() < MAX_ROWS {
            if stop == (0, pc).into() || hints.range_for((0, pc).into()).is_some() {
                break;
            }
            let Some(i) = vm.instruction_cache.get(pc).copied().flatten() else {
                break;
            };
            let Some(words) = vm.segments.memory.data[0].get(pc..pc + i.size()) else {
                break;
            };
            if words.iter().any(MemoryCell::is_none) {
                break;
            }
            let Some(row) = Row::lower(i, pc, ap_delta) else {
                break;
            };
            indirect += usize::from(matches!(row.right, Source::Indirect(_)));
            ap_delta += u16::from(!matches!(row.operation, Operation::IndirectEquality));
            rows.try_reserve(1).ok()?;
            rows.push(row);
            pc += i.size();
        }
        if rows.len() < MIN_ROWS || indirect < 4 {
            return None;
        }
        let entry = Self {
            tape: tapes.len() as u16,
            row: 0,
        };
        tapes.try_reserve(1).ok()?;
        tapes.push(Tape {
            rows,
            end: pc,
            ap_increment: ap_delta,
            recorded: 0,
        });
        Some(entry)
    }

    pub(super) fn run(
        self,
        tapes: &mut [Tape],
        vm: &mut VirtualMachine,
        stack_builtin: bool,
        max_steps: usize,
    ) -> bool {
        if stack_builtin || vm.segments.memory.has_validation_rule(STACK) {
            return false;
        }
        let tape = &mut tapes[usize::from(self.tape)];
        let [program, _, ..] = vm.segments.memory.data.as_slice() else {
            return false;
        };
        if program.len() < tape.end {
            return false;
        }
        let start = usize::from(self.row);
        let ap = vm.run_context.ap;
        let fp = vm.run_context.fp;
        let start_delta = tape.rows[start].ap_delta;
        let Some(max_ap) = ap.checked_add(usize::from(tape.ap_increment - start_delta)) else {
            return false;
        };
        let room = match &vm.trace {
            Some(trace) if (max_ap | fp | tape.end) <= u32::MAX as usize => {
                trace.capacity() - trace.len()
            }
            None => usize::MAX,
            _ => return false,
        };
        let count = room
            .min(tape.rows.len() - start)
            .min((usize::MAX - vm.current_step).min(max_steps));
        if count == 0 {
            return false;
        }
        let builtins = Builtins::new(
            vm.builtin_runners
                .iter()
                .chain(&vm.simulated_builtin_runners),
        );
        let memory = &mut vm.segments.memory;
        let mut end = start;
        for row in &tape.rows[start..start + count] {
            let row_ap = ap + usize::from(row.ap_delta - start_delta);
            if row.execute(memory, &builtins, row_ap, fp).is_none() {
                break;
            }
            end += 1;
        }
        if end == start {
            return false;
        }
        let (next_pc, next_delta) = tape
            .rows
            .get(end)
            .map_or((tape.end, tape.ap_increment), |r| (r.pc, r.ap_delta));
        if end > tape.recorded {
            let first = start.max(tape.recorded);
            for word in &mut memory.data[0][tape.rows[first].pc..next_pc] {
                word.mark_accessed();
            }
            let (mut lo, mut hi) = vm.rc_limits.unwrap_or((isize::MAX, isize::MIN));
            for row in &tape.rows[first..end] {
                lo = lo.min(row.limits.0 as isize);
                hi = hi.max(row.limits.1 as isize);
            }
            vm.rc_limits = Some((lo, hi));
            if start <= tape.recorded {
                tape.recorded = end;
            }
        }
        if let Some(trace) = &mut vm.trace {
            trace.push_program_rows_in_capacity(tape.rows[start..end].iter().map(|r| {
                (
                    r.pc as u32,
                    (ap + usize::from(r.ap_delta - start_delta)) as u32,
                    fp as u32,
                )
            }));
        }
        vm.run_context.pc.offset = next_pc;
        vm.run_context.ap = ap + usize::from(next_delta - start_delta);
        vm.current_step += end - start;
        #[cfg(test)]
        EXECUTED_ROWS.with(|x| x.set(x.get() + end - start));
        true
    }
}

// Most bitwise assertions target a handful of permanent segments. Keep the
// ordinary/builtin distinction outside the tape dispatch loop. Large segment
// IDs still support populated reads, and defer deductions to ordinary execution.
struct Builtins<'a> {
    occupied: u64,
    bitwise: Option<&'a BuiltinRunner>,
}

impl<'a> Builtins<'a> {
    fn new(runners: impl Iterator<Item = &'a BuiltinRunner>) -> Self {
        let mut occupied = 0;
        let mut bitwise = None;
        for runner in runners {
            let base = runner.base();
            if base < u64::BITS as usize {
                let bit = 1u64 << base;
                if occupied & bit == 0
                    && bitwise.is_none()
                    && matches!(runner, BuiltinRunner::Bitwise(_))
                {
                    bitwise = Some(runner);
                }
                occupied |= bit;
            }
        }
        Self { occupied, bitwise }
    }

    // Only the bitwise runner's deduction is pure. An unfamiliar runner must
    // receive exactly the original VM state, even if it would ultimately fail.
    fn missing(
        &self,
        memory: &Memory,
        address: Relocatable,
        dst: Option<MemoryCell>,
    ) -> Option<MemoryCell> {
        let segment = address.segment_index as usize;
        if segment >= u64::BITS as usize {
            return None;
        }
        if self.occupied & (1u64 << segment) == 0 {
            return dst;
        }
        let runner = self.bitwise.filter(|r| r.base() == segment)?;
        let position = address.offset % CELLS_PER_BITWISE as usize;
        if position < INPUT_CELLS_PER_BITWISE as usize {
            return dst;
        }
        let base = address.offset - position;
        // Raw field values from a public caller may panic during conversion.
        // Leave such a row to the interpreter with its complete prefix visible.
        let cells = memory
            .data
            .get(segment)?
            .get(base..base.checked_add(INPUT_CELLS_PER_BITWISE as usize)?)?;
        arithmetic_felt(cells[0])?;
        arithmetic_felt(cells[1])?;
        Some(MemoryCell::new(
            runner.deduce_memory_cell(address, memory).ok()??,
        ))
    }
}

impl Row {
    fn lower(i: CachedInstruction, pc: usize, ap_delta: u16) -> Option<Self> {
        let operation = match i.kind {
            ExecutionKind::AppendCopy => Operation::Copy,
            ExecutionKind::AppendAdd => Operation::Add,
            ExecutionKind::AppendMul => Operation::Mul,
            ExecutionKind::AppendSub => Operation::Sub,
            ExecutionKind::AssertEqOp0 => Operation::IndirectEquality,
            _ => return None,
        };
        let right = match i.op1_addr {
            Op1Addr::AP => Source::Stack(StackSlot {
                register: Register::AP,
                offset: i.off2,
            }),
            Op1Addr::FP => Source::Stack(StackSlot {
                register: Register::FP,
                offset: i.off2,
            }),
            Op1Addr::Imm if i.off2 == 1 => Source::Literal,
            Op1Addr::Op0 if matches!(operation, Operation::Copy | Operation::IndirectEquality) => {
                Source::Indirect(i.off2)
            }
            _ => return None,
        };
        Some(Self {
            pc,
            ap_delta,
            operation,
            dst: StackSlot {
                register: i.dst_register,
                offset: i.off0,
            },
            left: StackSlot {
                register: i.op0_register,
                offset: i.off1,
            },
            right,
            limits: {
                let (lo, hi) = i.offset_range();
                (lo as u16, hi as u16)
            },
        })
    }

    #[inline]
    fn execute(
        &self,
        memory: &mut Memory,
        builtins: &Builtins<'_>,
        ap: usize,
        fp: usize,
    ) -> Option<()> {
        let dst = self.dst.resolve(ap, fp)?;
        let left = self.left.resolve(ap, fp)?;
        if let Source::Indirect(offset) = self.right {
            return self.indirect(memory, builtins, dst, left, offset);
        }
        let stack = &memory.data[STACK];
        let (input, output) = if matches!(self.operation, Operation::Sub) {
            (dst, left)
        } else {
            (left, dst)
        };
        let a = stack.get(input)?.local_value()?;
        if !can_insert(stack, output) {
            return None;
        }
        let (b, right) = match self.right {
            Source::Stack(slot) => {
                let index = slot.resolve(ap, fp)?;
                (stack.get(index)?.local_value()?, Some(index))
            }
            Source::Literal => (memory.data[0][self.pc + 1].local_value()?, None),
            Source::Indirect(_) => unreachable!(),
        };
        let value = match self.operation {
            Operation::Copy => b.into_value_cell(),
            Operation::Add => add(a, b)?,
            Operation::Mul => MemoryCell::new((arithmetic_felt(a)? * arithmetic_felt(b)?).into()),
            Operation::Sub => MemoryCell::new((arithmetic_felt(a)? - arithmetic_felt(b)?).into()),
            Operation::IndirectEquality => unreachable!(),
        };
        let stack = &mut memory.data[STACK];
        insert_accessed(stack, output, value);
        stack[input].mark_accessed();
        if let Some(index) = right {
            stack[index].mark_accessed();
        }
        Some(())
    }

    #[inline]
    fn indirect(
        &self,
        memory: &mut Memory,
        builtins: &Builtins<'_>,
        dst: usize,
        left: usize,
        offset: i16,
    ) -> Option<()> {
        let stack = &memory.data[STACK];
        let ptr = stack.get(left)?.as_relocatable()?;
        let segment = usize::try_from(ptr.segment_index).ok()?;
        let index = ptr.offset.checked_add_signed(offset.into())?;
        let external = memory.data.get(segment)?;
        let target = external.get(index).copied().unwrap_or(MemoryCell::NONE);
        let dst_cell = stack.get(dst).copied().unwrap_or(MemoryCell::NONE);
        // Temporary pointers must first pass through Cairo memory's relocation rules.
        let old_dst = if dst_cell.is_some() {
            Some(dst_cell.local_value()?.into_value_cell())
        } else {
            if !can_insert(stack, dst) {
                return None;
            }
            None
        };
        let value = if target.is_some() {
            target.local_value()?.into_value_cell()
        } else {
            if segment == 0 || memory.has_validation_rule(segment) || !can_insert(external, index) {
                return None;
            }
            builtins.missing(memory, (ptr.segment_index, index).into(), old_dst)?
        };
        if old_dst.is_some_and(|old| old != value) {
            return None;
        }
        // Both inserts, including their capacity and validator checks, are now proven.
        if target.is_none() {
            insert_accessed(&mut memory.data[segment], index, value);
        } else {
            memory.data[segment][index].mark_accessed();
        }
        let stack = &mut memory.data[STACK];
        if old_dst.is_none() {
            insert_accessed(stack, dst, value);
        } else {
            stack[dst].mark_accessed();
        }
        stack[left].mark_accessed();
        Some(())
    }
}

#[inline]
fn can_insert(segment: &Vec<MemoryCell>, offset: usize) -> bool {
    offset < segment.capacity() && segment.get(offset).is_none_or(MemoryCell::is_none)
}

#[inline]
fn insert_accessed(segment: &mut Vec<MemoryCell>, offset: usize, mut value: MemoryCell) {
    value.mark_accessed();
    if offset >= segment.len() {
        segment.resize(offset, MemoryCell::NONE);
        segment.push(value);
    } else {
        segment[offset] = value;
    }
}

#[cfg(test)]
mod tests {
    use super::super::{tests::vm, BlockEngine};
    use super::*;
    use crate::{
        cairo_run::Cairo0RunConfig,
        hint_processor::builtin_hint_processor::builtin_hint_processor_definition::BuiltinHintProcessor,
        types::{layout_name::LayoutName, program::Program},
        vm::{
            runners::{builtin_runner::BitwiseBuiltinRunner, cairo_runner::CairoRunner},
            vm_core::assert_same_state,
        },
        Felt252,
    };

    // [fp-1] = [[fp-2]+k], [ap] = [[fp-2]+k], ap++, followed by
    // stack arithmetic. Vary k to cover all three outputs and sparse cells.
    fn bitwise_program() -> Vec<(u64, Option<i32>)> {
        let mut code = vec![];
        for i in 0..6 {
            let at = |base: u64, k: u64| base + ((0x8000 + i * 5 + k) << 32);
            code.push((at(0x400300007ffe7fff, 0), None));
            code.push((at(0x400300007ffe7fff, 1), None));
            code.push((at(0x480200007ffe8000, 2 + i % 3), None));
            code.push((0x484480017fff8000, Some(3)));
            code.push((0x48307ffe80007fff, None));
        }
        code
    }

    fn fixture(trace: bool, cap: usize) -> VirtualMachine {
        let mut v = vm(
            &bitwise_program(),
            &[
                (2, 0).into(),
                Felt252::from_hex_unchecked("0x987654321abcdef00123456789abcdef").into(),
            ],
            false,
        );
        let mut builtin = BitwiseBuiltinRunner::new(Some(8), true);
        builtin.base = 2;
        v.simulated_builtin_runners.push(builtin.into());
        v.segments.memory.data[2].reserve(64);
        if trace {
            v.trace = Some(Vec::with_capacity(cap).into());
        }
        v
    }

    fn step(
        vm: &mut VirtualMachine,
    ) -> Result<(), crate::vm::errors::vm_errors::VirtualMachineError> {
        let i = vm.decode_current_instruction()?;
        vm.run_instruction(&i)
    }

    #[test]
    fn tape_bitwise_and_arithmetic_match_every_trace_prefix() {
        let hints = RunHints::new(Vec::new(), &[]);
        for cap in 1..=bitwise_program().len() {
            let mut fast = fixture(true, cap);
            let mut reference = fixture(true, cap);
            let end = fast.segments.memory.data[0].len();
            let mut tapes = Vec::new();
            let entry = Entry::find(&mut tapes, &fast, 0, (0, end).into(), &hints).unwrap();
            assert!(entry.run(&mut tapes, &mut fast, false, usize::MAX));
            assert_eq!(fast.current_step, cap, "trace capacity {cap}");
            for _ in 0..cap {
                step(&mut reference).unwrap();
            }
            assert_same_state(&fast, &reference);
        }
    }

    #[test]
    fn tape_budget_matches_scalar_at_row_boundaries() {
        let hints = RunHints::new(Vec::new(), &[]);
        for trace in [false, true] {
            for budget in [0, 1, 3, 4, 29, 30] {
                let mut fast = fixture(trace, 64);
                let mut reference = fixture(trace, 64);
                let end = fast.segments.memory.data[0].len();
                let mut tapes = Vec::new();
                let entry = Entry::find(&mut tapes, &fast, 0, (0, end).into(), &hints).unwrap();
                let result = entry.run(&mut tapes, &mut fast, false, budget);
                for _ in 0..budget {
                    step(&mut reference).unwrap();
                }
                assert_eq!(fast.current_step, reference.current_step);
                assert_eq!(fast.current_step, budget.min(bitwise_program().len()));
                assert_same_state(&fast, &reference);
                assert_eq!(result, budget != 0);
            }
        }
    }

    #[test]
    fn tape_guard_commits_exact_prefix_before_a_bitwise_error() {
        let hints = RunHints::new(Vec::new(), &[]);
        for case in 0..8 {
            let make = || {
                let mut v = fixture(true, 64);
                match case {
                    // Inconsistent existing input, at the beginning of instance 2.
                    0 => v.insert_value((2, 10).into(), Felt252::ZERO).unwrap(),
                    // An out-of-range input must fail only when the output is read.
                    1 => v.segments.memory.data[1][1] = MemoryCell::new(Felt252::MAX.into()),
                    // A temporary pointer with a relocation rule uses the operand solver.
                    2 => {
                        v.add_temporary_segment();
                        v.add_relocation_rule((-1, 0).into(), (2, 0).into())
                            .unwrap();
                        v.segments.memory.data[1][0] = MemoryCell::new((-1, 0).into());
                    }
                    // A validator can fail after insertion and can observe the prefix.
                    3 => v.segments.memory.add_validation_rule(
                        2,
                        crate::vm::vm_memory::memory::ValidationRule(Box::new(|_, addr| {
                            Err(
                                crate::vm::errors::memory_errors::MemoryError::UnknownMemoryCell(
                                    Box::new(addr),
                                ),
                            )
                        })),
                    ),
                    4 => {
                        // Replace the first output load by a mismatching assertion
                        // on the still-absent XOR. The solver must insert XOR=0
                        // before the assertion error.
                        v.segments.memory.data[0][2] =
                            MemoryCell::new(0x400380037ffe7fffu64.into());
                        v.set_pc((0, 2).into());
                        v.instruction_cache[2] = Some(CachedInstruction::new(
                            v.decode_current_instruction().unwrap(),
                        ));
                        v.set_pc((0, 0).into());
                    }
                    5 => v.segments.memory.data.truncate(1),
                    6 => v.segments.memory.data[1][0] = MemoryCell::new((2, usize::MAX).into()),
                    7 => v.segments.memory.data[1][0] = MemoryCell::new((isize::MAX, 0).into()),
                    _ => unreachable!(),
                }
                v
            };
            let (mut fast, mut reference) = (make(), make());
            let end = fast.segments.memory.data[0].len();
            EXECUTED_ROWS.with(|x| x.set(0));
            let actual = BlockEngine::default().run(&mut fast, (0, end).into(), &hints);
            let expected = (|| {
                while reference.get_pc() != (0, end).into() {
                    step(&mut reference)?;
                }
                Ok::<_, crate::vm::errors::vm_errors::VirtualMachineError>(true)
            })();
            assert_eq!(
                actual.map_err(|e| format!("{e:?}")),
                expected.map_err(|e| format!("{e:?}")),
                "case {case}"
            );
            assert_same_state(&fast, &reference);
            assert_eq!(
                EXECUTED_ROWS.with(|x| x.get()),
                [10, 2, 12, 0, 2, 0, 0, 0][case]
            );
        }
    }

    #[test]
    fn cold_keccak_dispatch_matches_interpreter_and_covers_rounds() {
        let bytes = include_bytes!("../../../../../cairo_programs/keccak_integration_tests.json");
        let mut json: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        let main = json["identifiers"]["__main__.main"]["pc"].as_u64().unwrap() as usize;
        assert_eq!(json["data"][main + 3], "0xa");
        // Exercise two independent calls rather than warming a cache by hand.
        json["data"][main + 3] = "0x2".into();
        let program =
            Program::from_bytes(&serde_json::to_vec(&json).unwrap(), Some("main")).unwrap();
        for trace_enabled in [false, true] {
            let config = Cairo0RunConfig {
                layout: LayoutName::all_cairo,
                trace_enabled,
                ..Default::default()
            }
            .run_config()
            .unwrap();
            let mut fast = CairoRunner::new(&program, &config);
            let mut reference = CairoRunner::new(&program, &config);
            let end = fast.initialize(false).unwrap();
            assert_eq!(reference.initialize(false).unwrap(), end);
            EXECUTED_ROWS.with(|x| x.set(0));
            fast.run_until_pc(end, &mut BuiltinHintProcessor::new_empty())
                .unwrap();
            let mut processor = BuiltinHintProcessor::new_empty();
            let mut hints = RunHints::new(
                reference
                    .get_hint_data(
                        &program.shared_program_data.reference_manager,
                        &mut processor,
                    )
                    .unwrap(),
                &program.shared_program_data.hints_collection.hints_ranges,
            );
            while reference.vm.get_pc() != end {
                reference
                    .vm
                    .step_hint(&mut processor, &mut reference.exec_scopes, &mut hints)
                    .unwrap();
                step(&mut reference.vm).unwrap();
            }
            assert_same_state(&fast.vm, &reference.vm);
            let executed = EXECUTED_ROWS.with(|x| x.get());
            eprintln!(
                "cold Keccak trace={trace_enabled} executed={} tape={executed}",
                fast.vm.current_step
            );
            assert!(executed * 10 > fast.vm.current_step * 7);
        }
    }
}
