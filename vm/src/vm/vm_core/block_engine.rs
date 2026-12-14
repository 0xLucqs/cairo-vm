//! Lower consecutive Cairo instructions to a register program. Direct inputs are read once
//! at entry. Indirect reads can follow pointers produced by earlier rows.
//! Only a fully evaluated block commits; an unsupported value re-enters normal execution.

use super::{CachedInstruction, ExecutionKind, VirtualMachine};
use crate::{
    hint_processor::hint_processor_definition::RunHints,
    math_utils::small_signed_felt,
    types::{
        instruction::{ApUpdate, Op1Addr, Opcode, OpcodeExtension, PcUpdate, Register, Res},
        relocatable::Relocatable,
    },
    vm::{
        errors::vm_errors::VirtualMachineError, trace::trace_entry::TraceEntry,
        vm_memory::memory::MemoryCell,
    },
    Felt252,
};

#[path = "block_engine/array_loop.rs"]
mod array_loop;
#[path = "induction.rs"]
mod induction;
#[path = "block_engine/straightline.rs"]
mod straightline;

const MAX_FRAME_ENTRIES: usize = 128;
// Large or sparsely populated program segments still have a bounded cache.
// Each address bucket holds only a one-based index. Plans exist for visited entries.
const MAX_PLAN_BUCKETS: usize = 1 << 14;
const SEGMENT_STRIDE: usize = 0x9e37;
const UNUSED_PC: Relocatable = Relocatable {
    segment_index: 0,
    offset: usize::MAX,
};
const _: () = assert!(MAX_PLAN_BUCKETS <= u16::MAX as usize);
const MAX_ROWS: usize = 12;
const MAX_INPUTS: usize = 3 * MAX_ROWS;
const MAX_OUTPUTS: usize = 2 * MAX_ROWS; // Calls write both links.
const OUTPUT_BASE: u8 = MAX_INPUTS as u8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    Stack(Register, isize),
    Literal(usize),
}

#[derive(Clone, Copy)]
enum Action {
    Copy(u8),
    Load {
        base: u8,
        offset: i16,
    },
    Add(u8, u8),
    Mul(u8, u8),
    Sub(u8, u8),
    CheckAdd {
        dst: u8,
        left: u8,
        right: u8,
    },
    Advance(isize),
    Call(usize),
    Return {
        fp: u8,
        pc: u8,
    },
    Jnz {
        condition: u8,
        target: usize,
        increment: bool,
    },
    Jump(usize),
}

impl Action {
    fn writes(self) -> usize {
        match self {
            Self::Call(_) => 2,
            Self::Copy(_)
            | Self::Load { .. }
            | Self::Add(_, _)
            | Self::Mul(_, _)
            | Self::Sub(_, _) => 1,
            _ => 0,
        }
    }
}

struct Row {
    pc: usize,
    ap_delta: u8,
    fp_delta: Option<u8>,
    words: u8,
    action: Action,
}

#[derive(Default)]
struct Plan {
    start: Relocatable,
    end: usize,
    outputs: usize,
    frame_delta: Option<u8>,
    max_pc: usize,
    needs_plain_stack: bool,
    code_recorded: bool,
    frame: Option<induction::FrameTransfer>,
    array_index: Option<usize>,
    straight: Option<straightline::Entry>,
    known_entries: usize,
    limits: (isize, isize),
    inputs: Vec<Input>,
    rows: Vec<Row>,
}

struct Scratch {
    registers: [MemoryCell; MAX_INPUTS + MAX_OUTPUTS],
    // At most three operand reads per row, including indirect targets.
    unmarked: [Relocatable; MAX_INPUTS],
}

impl Default for Scratch {
    fn default() -> Self {
        Self {
            registers: [MemoryCell::NONE; MAX_INPUTS + MAX_OUTPUTS],
            unmarked: [UNUSED_PC; MAX_INPUTS],
        }
    }
}

impl Plan {
    fn input(&mut self, location: Input) -> u8 {
        if let Some(register) = self.inputs.iter().position(|&old| old == location) {
            return register as u8;
        }
        let register = self.inputs.len();
        self.inputs.push(location);
        register as u8
    }

    fn stack(&mut self, base: Register, offset: i16) -> Option<u8> {
        let origin = match base {
            Register::AP => Some(self.outputs),
            Register::FP => self.frame_delta.map(usize::from),
        };
        let Some(origin) = origin else {
            return Some(self.input(Input::Stack(Register::FP, isize::from(offset))));
        };
        let delta = origin as isize + isize::from(offset);
        if delta >= 0 {
            return (delta < self.outputs as isize).then(|| OUTPUT_BASE + delta as u8);
        }
        Some(self.input(Input::Stack(Register::AP, delta)))
    }

    fn op1(&mut self, i: CachedInstruction, pc: usize) -> Option<u8> {
        match i.op1_addr {
            Op1Addr::AP => self.stack(Register::AP, i.off2),
            Op1Addr::FP => self.stack(Register::FP, i.off2),
            Op1Addr::Imm if i.off2 == 1 => Some(self.input(Input::Literal(pc + 1))),
            _ => None,
        }
    }

    fn lower(&mut self, i: CachedInstruction, pc: usize, code: &[MemoryCell]) -> Option<Action> {
        let displacement = || {
            // Folding only recognized signed immediates avoids speculative field arithmetic.
            let offset = small_signed_felt(&code.get(pc + 1)?.as_felt()?)?;
            isize::try_from(offset).ok()
        };
        let target = || pc.checked_add_signed(displacement()?);
        match i.kind {
            ExecutionKind::AppendCopy if i.op1_addr == Op1Addr::Op0 => Some(Action::Load {
                base: self.stack(i.op0_register, i.off1)?,
                offset: i.off2,
            }),
            ExecutionKind::AppendCopy | ExecutionKind::AppendAdd | ExecutionKind::AppendMul => {
                let left = self.stack(i.op0_register, i.off1)?;
                let right = self.op1(i, pc)?;
                Some(match i.kind {
                    ExecutionKind::AppendCopy => Action::Copy(right),
                    ExecutionKind::AppendAdd => Action::Add(left, right),
                    _ => Action::Mul(left, right),
                })
            }
            ExecutionKind::AppendSub => {
                let left = self.stack(i.dst_register, i.off0)?;
                let right = self.op1(i, pc)?;
                Some(Action::Sub(left, right))
            }
            ExecutionKind::Call => Some(Action::Call(target()?)),
            ExecutionKind::Return => Some(Action::Return {
                fp: self.stack(Register::FP, i.off0)?,
                pc: self.stack(Register::FP, i.off2)?,
            }),
            ExecutionKind::Jnz if i.op1_addr == Op1Addr::Imm && i.off2 == 1 => {
                let condition = self.stack(i.dst_register, i.off0)?;
                self.stack(i.op0_register, i.off1)?;
                Some(Action::Jnz {
                    condition,
                    target: target()?,
                    increment: i.ap_update == ApUpdate::Add1,
                })
            }
            ExecutionKind::Generic
                if i.opcode_extension == OpcodeExtension::Stone
                    && i.opcode == Opcode::AssertEq
                    && i.pc_update == PcUpdate::Regular
                    && i.ap_update == ApUpdate::Regular
                    && i.res == Res::Add
                    && matches!(i.op1_addr, Op1Addr::AP | Op1Addr::FP) =>
            {
                Some(Action::CheckAdd {
                    dst: self.stack(i.dst_register, i.off0)?,
                    left: self.stack(i.op0_register, i.off1)?,
                    right: self.op1(i, pc)?,
                })
            }
            ExecutionKind::Generic
                if i.opcode_extension == OpcodeExtension::Stone
                    && i.opcode == Opcode::NOp
                    && i.res == Res::Op1
                    && i.op1_addr == Op1Addr::Imm
                    && i.off2 == 1 =>
            {
                self.stack(i.dst_register, i.off0)?;
                self.stack(i.op0_register, i.off1)?;
                match (i.pc_update, i.ap_update) {
                    (PcUpdate::JumpRel, ApUpdate::Regular) => Some(Action::Jump(target()?)),
                    (PcUpdate::Regular, ApUpdate::Add) => Some(Action::Advance(displacement()?)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    #[cfg(test)]
    fn compile(&mut self, vm: &VirtualMachine, stop: Relocatable, hints: &RunHints<'_>) {
        self.compile_at(vm, stop, hints, vm.run_context.pc.offset, &[]);
    }

    fn compile_at(
        &mut self,
        vm: &VirtualMachine,
        stop: Relocatable,
        hints: &RunHints<'_>,
        start: usize,
        frame_entries: &[usize],
    ) {
        let segment = vm.run_context.pc.segment_index;
        self.start = (segment, start).into();
        self.known_entries = frame_entries.len();
        self.end = start;
        self.outputs = 0;
        self.frame_delta = None;
        self.max_pc = start;
        self.code_recorded = false;
        self.frame = None;
        self.needs_plain_stack = false;
        self.inputs.clear();
        self.rows.clear();
        self.limits = (isize::MAX, isize::MIN);
        if self.inputs.try_reserve(MAX_INPUTS).is_err() || self.rows.try_reserve(MAX_ROWS).is_err()
        {
            return;
        }
        let code = &vm.segments.memory.data[segment as usize];
        let mut pc = start;
        while self.rows.len() < MAX_ROWS {
            let address = (segment, pc).into();
            if stop == address
                || hints.range_for(address).is_some()
                || (pc != start && frame_entries.contains(&pc))
            {
                break;
            }
            // Contract bytecode lives outside the program decoder cache. A speculative
            // decode failure ends the plan. Only the interpreter reports errors at a live PC.
            let decoded = if segment == 0 {
                vm.instruction_cache.get(pc).copied().flatten()
            } else {
                code.get(pc)
                    .and_then(|_| vm.decode_instruction_at(address).ok())
                    .map(CachedInstruction::new)
            };
            let Some(i) = decoded else {
                break;
            };
            // A public caller can replace program memory after warming the decoder.
            // Only populated words are write-once across ordinary built-in hints.
            if code
                .get(pc..pc + i.size())
                .is_none_or(|words| words.iter().any(MemoryCell::is_none))
            {
                break;
            }
            let input_count = self.inputs.len();
            let Some(action) = self.lower(i, pc, code) else {
                self.inputs.truncate(input_count);
                break;
            };
            self.rows.push(Row {
                pc,
                ap_delta: self.outputs as u8,
                fp_delta: self.frame_delta,
                words: i.size() as u8,
                action,
            });
            self.outputs += action.writes();
            self.needs_plain_stack |= matches!(action, Action::Call(_) | Action::Sub(_, _));
            let (lo, hi) = i.offset_range();
            self.limits = (self.limits.0.min(lo), self.limits.1.max(hi));
            self.max_pc = self.max_pc.max(pc);
            self.end = pc + i.size();
            pc = match action {
                Action::Call(target) => {
                    if segment == 0 && target == start && self.frame_delta.is_none() {
                        self.frame = induction::FrameTransfer::infer(self);
                    }
                    self.frame_delta = Some(self.outputs as u8);
                    target
                }
                // Past an AP adjustment the output count no longer locates the stack top.
                Action::Advance(0) => self.end,
                Action::Advance(_)
                | Action::Jnz {
                    increment: true, ..
                } => break,
                // Unlike the program cache, contract decoding can see untaken paths.
                // End at a branch instead of speculating on which path will execute.
                Action::Jnz { .. } if segment != 0 => break,
                Action::Jnz { target, .. } | Action::Jump(target) => target,
                Action::Return { .. } => break,
                _ => self.end,
            };
        }
    }

    fn execute(
        &mut self,
        vm: &mut VirtualMachine,
        scratch: &mut Scratch,
        stack_builtin: bool,
        max_steps: usize,
    ) -> Option<()> {
        if self
            .frame
            .as_ref()
            .is_some_and(|f| f.run(vm, self, stack_builtin, max_steps).is_some())
        {
            self.code_recorded = true;
            return Some(());
        }
        if self.rows.is_empty() || (self.needs_plain_stack && stack_builtin) {
            return None;
        }
        if self.rows.len() > max_steps {
            return None;
        }
        let ap = vm.run_context.ap;
        let fp = vm.run_context.fp;
        let mut next_ap = ap.checked_add(self.outputs)?;
        let final_step = vm.current_step.checked_add(self.rows.len())?;
        if let Some(trace) = &vm.trace {
            if trace.capacity() - trace.len() < self.rows.len()
                || (next_ap | fp | self.max_pc) > u32::MAX as usize
            {
                return None;
            }
        }
        let segment = vm.run_context.pc.segment_index;
        let memory = &vm.segments.memory;
        let code = memory.data.get(segment as usize)?;
        let stack = memory.data.get(1)?;
        if self.outputs != 0 && (stack.len() != ap || stack.capacity() - stack.len() < self.outputs)
        {
            return None;
        }
        let mut unmarked_count = 0;
        for (reg, input) in self.inputs.iter().enumerate() {
            let cell = match *input {
                Input::Stack(base, delta) => {
                    let base = match base {
                        Register::AP => ap,
                        Register::FP => fp,
                    };
                    let index = base.checked_add_signed(delta)?;
                    let cell = *stack.get(index)?;
                    if !cell.is_accessed() {
                        scratch.unmarked[unmarked_count] = (1, index).into();
                        unmarked_count += 1;
                    }
                    cell
                }
                Input::Literal(pc) => *code.get(pc)?,
            };
            scratch.registers[reg] = cell.local_value()?;
        }
        let mut next_pc: Relocatable = (segment, self.end).into();
        let mut next_fp = fp;
        for (index, row) in self.rows.iter().enumerate() {
            let last = index + 1 == self.rows.len();
            let dst = MAX_INPUTS + usize::from(row.ap_delta);
            let reg = |idx: u8| scratch.registers[usize::from(idx)];
            let value = match row.action {
                Action::Copy(src) => reg(src).into_value_cell(),
                Action::Load { base, offset } => {
                    let mut addr = reg(base).as_relocatable()?;
                    addr.offset = addr.offset.checked_add_signed(offset.into())?;
                    // Pending outputs are beyond the end of the stack. Reading one,
                    // a hole, or a value requiring relocation or deduction falls back.
                    let cell = memory.get_local_cell(addr)?;
                    if !cell.is_accessed() {
                        scratch.unmarked[unmarked_count] = addr;
                        unmarked_count += 1;
                    }
                    cell.into_value_cell()
                }
                Action::Add(a, b) => add(reg(a), reg(b))?,
                Action::CheckAdd { dst, left, right } => {
                    // A missing operand or a mismatch needs the interpreter's deductions
                    // and precise failure state. No speculative writes are visible yet.
                    if add(reg(left), reg(right))? != reg(dst).into_value_cell() {
                        return None;
                    }
                    continue;
                }
                Action::Advance(delta) => {
                    next_ap = next_ap.checked_add_signed(delta)?;
                    continue;
                }
                Action::Sub(a, b) => {
                    let (left, right) = (reg(a), reg(b));
                    let difference = match (left.as_relocatable(), right.as_relocatable()) {
                        (Some(x), Some(y)) if x.segment_index == y.segment_index => {
                            Felt252::from(x.offset as i128 - y.offset as i128)
                        }
                        _ => arithmetic_felt(left)? - arithmetic_felt(right)?,
                    };
                    MemoryCell::new(difference.into())
                }
                Action::Mul(a, b) => {
                    MemoryCell::new((arithmetic_felt(reg(a))? * arithmetic_felt(reg(b))?).into())
                }
                Action::Call(target) => {
                    if last {
                        next_pc = (segment, target).into();
                    }
                    let caller_fp = next_fp;
                    next_fp = ap + usize::from(row.ap_delta) + 2;
                    scratch.registers[dst + 1] = MemoryCell::new((segment, row.pc + 2).into());
                    MemoryCell::new((1, caller_fp).into())
                }
                Action::Return { fp, pc } => {
                    next_pc = reg(pc).as_relocatable()?;
                    next_fp = reg(fp).as_relocatable()?.offset;
                    break;
                }
                Action::Jnz {
                    condition,
                    target,
                    increment,
                } => {
                    if increment {
                        next_ap = next_ap.checked_add(1)?;
                    }
                    let actual = if reg(condition).as_felt() == Some(Felt252::ZERO) {
                        row.pc + 2
                    } else {
                        target
                    };
                    if last {
                        next_pc = (segment, actual).into();
                    } else if actual != target {
                        return None;
                    }
                    continue;
                }
                Action::Jump(target) => {
                    if last {
                        next_pc = (segment, target).into();
                    }
                    continue;
                }
            };
            scratch.registers[dst] = value;
        }

        // All fallible calculations have finished; omission of step callbacks is opt-in.
        let (code, stack) = vm
            .segments
            .memory
            .code_and_unvalidated_stack(segment as usize)?;
        let output = &mut scratch.registers[MAX_INPUTS..MAX_INPUTS + self.outputs];
        for cell in &mut *output {
            cell.mark_accessed();
        }
        stack.extend_from_slice(output);
        if !self.code_recorded {
            for row in &self.rows {
                for word in &mut code[row.pc..row.pc + usize::from(row.words)] {
                    word.mark_accessed();
                }
            }
            vm.record_offset_range(self.limits);
            self.code_recorded = true;
        }
        for &address in &scratch.unmarked[..unmarked_count] {
            vm.segments.memory.mark_as_accessed(address);
        }
        if let Some(trace) = &mut vm.trace {
            let rows = self.rows.iter().map(|row| {
                (
                    row.pc as u32,
                    (ap + usize::from(row.ap_delta)) as u32,
                    row.fp_delta.map_or(fp, |delta| ap + usize::from(delta)) as u32,
                )
            });
            if segment == 0 {
                trace.push_program_rows_in_capacity(rows);
            } else {
                for (pc, ap, fp) in rows {
                    trace.push(TraceEntry {
                        pc: (segment, pc as usize).into(),
                        ap: ap as usize,
                        fp: fp as usize,
                    });
                }
            }
        }
        vm.run_context.pc = next_pc;
        vm.run_context.fp = next_fp;
        vm.run_context.ap = next_ap;
        vm.current_step = final_step;
        Some(())
    }
}

// Scratch evaluation runs before any observable write, so malformed raw public field
// values must take the interpreter path, including any debug panic and its prior effects.
#[inline]
fn arithmetic_felt(cell: MemoryCell) -> Option<Felt252> {
    let value = cell.as_felt()?;
    const PRIME_HIGH_LIMB: u64 = (1 << 59) + 17;
    (value.to_raw()[0] < PRIME_HIGH_LIMB).then_some(value)
}

#[inline]
fn add(a: MemoryCell, b: MemoryCell) -> Option<MemoryCell> {
    match (a.as_relocatable(), b.as_relocatable()) {
        (None, None) => Some(MemoryCell::new(
            (arithmetic_felt(a)? + arithmetic_felt(b)?).into(),
        )),
        (Some(ptr), None) => Some(MemoryCell::new((ptr + &arithmetic_felt(b)?).ok()?.into())),
        (None, Some(ptr)) => Some(MemoryCell::new((ptr + &arithmetic_felt(a)?).ok()?.into())),
        _ => None,
    }
}

/// Direct-mapped slots hold only visited entries. A slot collision evicts a plan,
/// never a Cairo instruction. Callers must check the full start address.
#[derive(Default)]
struct PlanCache {
    by_pc: Vec<u16>,
    slots: Vec<Plan>,
}

impl PlanCache {
    #[inline]
    fn index(&mut self, pc: usize, code_len: usize) -> Option<usize> {
        if self.by_pc.is_empty() {
            let buckets = code_len.min(MAX_PLAN_BUCKETS).next_power_of_two();
            self.by_pc.try_reserve_exact(buckets).ok()?;
            self.by_pc.resize(buckets, 0);
        }
        let bucket = pc & (self.by_pc.len() - 1);
        let index = self.by_pc[bucket];
        if index != 0 {
            return Some(usize::from(index - 1));
        }
        let slot = self.slots.len();
        self.slots.try_reserve(1).ok()?;
        self.slots.push(Plan {
            start: UNUSED_PC,
            ..Default::default()
        });
        self.by_pc[bucket] = (slot + 1) as u16;
        Some(slot)
    }

    fn contract(&mut self, pc: Relocatable) -> Option<&mut Plan> {
        // Spread the same entry offset in different contract segments across slots.
        let key = pc.offset ^ (pc.segment_index as usize).wrapping_mul(SEGMENT_STRIDE);
        let slot = self.index(key, MAX_PLAN_BUCKETS)?;
        Some(&mut self.slots[slot])
    }
}

#[derive(Default)]
pub(crate) struct BlockEngine {
    program: PlanCache,
    contracts: PlanCache,
    #[cfg(test)]
    contract_hits: usize,
    hint_count: usize,
    frame_entries: Vec<usize>,
    array_loops: Vec<array_loop::ArrayLoop>,
    tapes: Vec<straightline::Tape>,
    scratch: Scratch,
}

impl BlockEngine {
    /// Discover recursive entries before selecting the executable plans for this PC.
    #[cold]
    #[inline(never)]
    fn compile_entry(
        &mut self,
        slot: usize,
        vm: &VirtualMachine,
        stop: Relocatable,
        hints: &RunHints<'_>,
    ) {
        let pc = vm.run_context.pc.offset;
        let plan = &mut self.program.slots[slot];
        plan.compile_at(vm, stop, hints, pc, &self.frame_entries);
        // A trace or stack growth boundary may have shifted dispatch to an
        // instruction inside a recursion. Stop its caller at a proven header.
        let old_entries = self.frame_entries.len();
        for row in &plan.rows {
            let Action::Call(target) = row.action else {
                continue;
            };
            if self.frame_entries.len() >= MAX_FRAME_ENTRIES || self.frame_entries.contains(&target)
            {
                continue;
            }
            let eligible = if target <= row.pc
                && array_loop::ArrayLoop::discover(
                    &mut self.array_loops,
                    vm,
                    stop,
                    hints,
                    target,
                    row.pc,
                ) {
                true
            } else if target == plan.start.offset {
                plan.frame.is_some()
            } else if plan.rows.iter().any(|r| r.pc == target)
                && plan
                    .rows
                    .iter()
                    .any(|r| matches!(r.action, Action::Jnz { .. }))
            {
                // Only inspect a callee when this plan contains its entry
                // and a conditional. Straight-line calls need no probe.
                let mut entry = Plan::default();
                entry.compile_at(vm, stop, hints, target, &self.frame_entries);
                entry.frame.is_some()
            } else {
                false
            };
            if eligible && self.frame_entries.try_reserve(1).is_ok() {
                self.frame_entries.push(target);
            }
        }
        if self.frame_entries.len() != old_entries {
            plan.compile_at(vm, stop, hints, pc, &self.frame_entries);
        }
        plan.straight = straightline::Entry::find(&mut self.tapes, vm, pc, stop, hints);
        plan.array_index = self.array_loops.iter().position(|p| p.entry() == pc);
    }

    fn execute_contract(
        &mut self,
        vm: &mut VirtualMachine,
        stop: Relocatable,
        hints: &RunHints<'_>,
        stack_builtin: bool,
        max_steps: usize,
    ) -> Option<()> {
        let pc = vm.run_context.pc;
        let plan = self.contracts.contract(pc)?;
        if plan.start == pc {
            let result = plan.execute(vm, &mut self.scratch, stack_builtin, max_steps);
            #[cfg(test)]
            if result.is_some() {
                self.contract_hits += 1;
            }
            return result;
        }
        let segment = pc.segment_index as usize;
        vm.segments.memory.data.get(segment)?.get(pc.offset)?;
        plan.compile_at(vm, stop, hints, pc.offset, &[]);
        let result = plan.execute(vm, &mut self.scratch, stack_builtin, max_steps);
        // SNOS may delete unaccessed bytecode. Retain a declined plan only if
        // earlier steps already protected every instruction word.
        if !plan.code_recorded && !plan.rows.is_empty() {
            let code = &vm.segments.memory.data[segment];
            if !code[pc.offset].is_accessed() {
                plan.start = UNUSED_PC;
            } else if plan.rows.iter().any(|row| {
                code[row.pc..row.pc + usize::from(row.words)]
                    .iter()
                    .any(|word| !word.is_accessed())
            }) {
                // A cached empty plan means interpret this instruction.
                plan.rows.clear();
            }
        }
        result
    }

    // Keep the steady dispatch frame alive across consecutive cached entries.
    #[inline(always)]
    fn execute_at(
        &mut self,
        vm: &mut VirtualMachine,
        stop: Relocatable,
        hints: &RunHints<'_>,
        stack_builtin: bool,
        max_steps: usize,
    ) -> Option<()> {
        if vm.run_context.pc.segment_index != 0 {
            return self.execute_contract(vm, stop, hints, stack_builtin, max_steps);
        }
        let pc = vm.run_context.pc.offset;
        vm.instruction_cache.get(pc)?.as_ref()?;
        let code_len = vm.segments.memory.data.first()?.len();
        if pc >= code_len {
            return None;
        }
        let slot = self.program.index(pc, code_len)?;
        let plan = &self.program.slots[slot];
        if plan.start.offset != pc || plan.known_entries != self.frame_entries.len() {
            self.compile_entry(slot, vm, stop, hints);
        }
        let plan = &mut self.program.slots[slot];
        if let Some(index) = plan.array_index {
            if self.array_loops[index]
                .run(vm, stack_builtin, max_steps)
                .is_some()
            {
                return Some(());
            }
        }
        if plan
            .straight
            .is_some_and(|entry| entry.run(&mut self.tapes, vm, stack_builtin, max_steps))
        {
            return Some(());
        }
        plan.execute(vm, &mut self.scratch, stack_builtin, max_steps)
    }

    pub(crate) fn run(
        &mut self,
        vm: &mut VirtualMachine,
        stop: Relocatable,
        hints: &RunHints<'_>,
    ) -> Result<bool, VirtualMachineError> {
        self.run_inner(vm, stop, hints, None)
    }

    pub(crate) fn run_with_budget(
        &mut self,
        vm: &mut VirtualMachine,
        stop: Relocatable,
        hints: &RunHints<'_>,
        remaining: &mut usize,
    ) -> Result<bool, VirtualMachineError> {
        self.run_inner(vm, stop, hints, Some(remaining))
    }

    #[inline(always)]
    fn run_inner(
        &mut self,
        vm: &mut VirtualMachine,
        stop: Relocatable,
        hints: &RunHints<'_>,
        mut remaining: Option<&mut usize>,
    ) -> Result<bool, VirtualMachineError> {
        if vm.skip_instruction_execution {
            return Ok(false);
        }
        #[cfg(feature = "test_utils")]
        if vm.hooks.is_some() {
            return Ok(false);
        }
        // Each nonempty extension appends data, even when replacing an existing
        // hint. A newly installed hint can split any previously compiled plan.
        if hints.has_extensions() && self.hint_count != hints.datas.len() {
            *self = Self {
                hint_count: hints.datas.len(),
                ..Self::default()
            };
        }
        let can_run = |pc: Relocatable| {
            (pc.segment_index == 0 || pc.segment_index > 1)
                && pc != stop
                && hints.range_for(pc).is_none()
        };
        if !can_run(vm.run_context.pc) {
            return Ok(false);
        }
        // Builtin placement stays fixed until the next hint or hook.
        let stack_builtin = vm.execution_segment_has_builtin();
        if remaining.as_deref() == Some(&0) {
            return Ok(false);
        }
        loop {
            let before = vm.current_step;
            let max_steps = remaining.as_deref().copied().unwrap_or(usize::MAX);
            if self
                .execute_at(vm, stop, hints, stack_builtin, max_steps)
                .is_none()
            {
                vm.step_instruction()?;
            }
            let executed = vm.current_step.wrapping_sub(before);
            if let Some(steps) = remaining.as_deref_mut() {
                *steps -= executed;
                if *steps == 0 {
                    return Ok(true);
                }
            }
            if !can_run(vm.run_context.pc) {
                return Ok(true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::relocatable::MaybeRelocatable;
    use crate::vm::vm_core::{assert_same_state, VirtualMachineConfig};
    use std::collections::HashMap;
    use std::num::NonZeroUsize;

    const COPY: u64 = 0x48127fff7fff8000;
    const ADD: u64 = 0x48307fff7ffe8000;
    const MUL: u64 = 0x48507fff7ffe8000;
    const SUB: u64 = 0x48307ffe80007fff;
    const CALL: u64 = 0x1104800180018000;
    const RET: u64 = 0x208b7fff7fff7ffe;
    const JNZ: u64 = 0x20780017fff7fff;
    const JUMP: u64 = 0x10780017fff7fff;

    fn contract_vm(words: &[u64], trace: bool) -> VirtualMachine {
        let mut machine = vm(&[], &[2u32.into(), 7u32.into()], trace);
        for (offset, &word) in words.iter().enumerate() {
            machine.insert_value((2, offset).into(), word).unwrap();
        }
        machine.set_pc((2, 0).into());
        machine
    }

    fn scalar_steps(vm: &mut VirtualMachine, count: usize) {
        for _ in 0..count {
            let instruction = vm.decode_current_instruction().unwrap();
            vm.run_instruction(&instruction).unwrap();
        }
    }

    #[test]
    fn contract_cache_reuses_nested_calls_with_segment_qualified_links_and_trace() {
        let words = [CALL, 4, JUMP, 7, CALL, 3, RET, COPY, RET];
        let entry = (2, 0).into();
        let stop = (2, 9).into();
        let mut hints = RunHints::new(Vec::new(), &[]);
        hints.extend(HashMap::from([((3, 0).into(), vec![crate::any_box!(())])]));
        for trace in [false, true] {
            let mut fast = contract_vm(&words, trace);
            let mut reference = contract_vm(&words, trace);
            let mut engine = BlockEngine::default();
            for call in 0..2 {
                fast.set_pc(entry);
                reference.set_pc(entry);
                assert!(engine.run(&mut fast, stop, &hints).unwrap());
                scalar_steps(&mut reference, 6);
                assert_same_state(&fast, &reference);
                let plan = engine.contracts.contract(entry).unwrap();
                assert_eq!(plan.start, entry);
                assert!(plan.code_recorded);
                assert_eq!(plan.rows.len(), 4);
                assert_eq!(engine.contract_hits, 3 * call);
                assert_eq!(
                    fast.get_relocatable((1, 5 + 5 * call).into()).unwrap(),
                    (2, 6).into()
                );
            }
            assert_eq!(engine.contracts.slots.len(), 3);
        }
    }

    #[test]
    fn contract_collisions_recompile_for_the_exact_segment_and_offset() {
        let hints = RunHints::new(Vec::new(), &[]);
        let mut engine = BlockEngine::default();
        let other_segment = 2 + MAX_PLAN_BUCKETS as isize;
        let mut fast = contract_vm(&[COPY], true);
        let mut reference = contract_vm(&[COPY], true);
        for vm in [&mut fast, &mut reference] {
            for _ in 3..=other_segment {
                vm.add_memory_segment();
            }
            vm.insert_value((other_segment, 0).into(), ADD).unwrap();
            vm.insert_value((2, MAX_PLAN_BUCKETS).into(), MUL).unwrap();
        }
        for (segment, offset) in [(2, 0), (other_segment, 0), (2, MAX_PLAN_BUCKETS), (2, 0)] {
            let pc = (segment, offset).into();
            fast.set_pc(pc);
            reference.set_pc(pc);
            assert!(engine
                .run(&mut fast, (segment, offset + 1).into(), &hints)
                .unwrap());
            scalar_steps(&mut reference, 1);
            assert_same_state(&fast, &reference);
            assert_eq!(engine.contracts.slots.len(), 1);
        }
    }

    #[test]
    fn adding_a_hint_splits_warm_contract_and_program_plans() {
        for segment in [0, 2] {
            let mut hints = RunHints::new(Vec::new(), &[]);
            let mut engine = BlockEngine::default();
            let make = || {
                if segment == 0 {
                    vm(&[(COPY, None); 3], &[7u32.into()], true)
                } else {
                    contract_vm(&[COPY; 3], true)
                }
            };
            let (mut fast, mut reference) = (make(), make());
            let stop = (segment, 3).into();
            for count in [3, 2, 1] {
                if count < 3 {
                    hints.extend(HashMap::from([(
                        (segment, count).into(),
                        vec![crate::any_box!(())],
                    )]));
                }
                fast.set_pc((segment, 0).into());
                reference.set_pc((segment, 0).into());
                assert!(engine.run(&mut fast, stop, &hints).unwrap());
                scalar_steps(&mut reference, count);
                assert_same_state(&fast, &reference);
                assert!(!engine.run(&mut fast, stop, &hints).unwrap());
            }
        }
    }

    #[test]
    fn contract_fallback_does_not_pin_unaccessed_bytecode() {
        let mut machine = contract_vm(&[COPY, COPY], true);
        let mut engine = BlockEngine::default();
        let hints = RunHints::new(Vec::new(), &[]);
        let stop = (2, 2).into();
        for _ in 0..2 {
            machine.set_pc((2, 0).into());
            engine
                .run_with_budget(&mut machine, stop, &hints, &mut 1)
                .unwrap();
        }
        let second = (2, 1).into();
        machine.delete_unaccessed(second).unwrap();
        machine.insert_value(second, 0x8000_8000_8000_u64).unwrap();
        machine.set_pc((2, 0).into());
        let error = engine.run(&mut machine, stop, &hints).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Unsupported generic instruction at pc 2:1: 0x800080008000"
        );
        assert_eq!(machine.get_pc(), second);
        assert_eq!(machine.current_step, 3);
    }

    #[test]
    fn warm_contract_stops_at_each_budget_and_reports_only_executed_errors() {
        let words = [ADD, COPY, MUL, 0x8000_8000_8000];
        let hints = RunHints::new(Vec::new(), &[]);
        let stop = (2, 4).into();
        for budget in 0..=4 {
            let mut engine = BlockEngine::default();
            let mut fast = contract_vm(&words, true);
            let mut reference = contract_vm(&words, true);
            engine
                .run_with_budget(&mut fast, stop, &hints, &mut 3)
                .unwrap();
            scalar_steps(&mut reference, 3);
            fast.set_pc((2, 0).into());
            reference.set_pc((2, 0).into());
            let mut remaining = budget;
            let result = engine.run_with_budget(&mut fast, stop, &hints, &mut remaining);
            scalar_steps(&mut reference, budget.min(3));
            if budget > 3 {
                let error = result.unwrap_err();
                assert!(matches!(error, VirtualMachineError::GenericInstruction(_)));
                assert_eq!(
                    error.to_string(),
                    reference
                        .decode_current_instruction()
                        .unwrap_err()
                        .to_string()
                );
                assert_eq!(
                    error.to_string(),
                    "Unsupported generic instruction at pc 2:3: 0x800080008000"
                );
            } else {
                assert_eq!(result.unwrap(), budget > 0);
            }
            assert_eq!(remaining, budget.saturating_sub(3));
            assert_same_state(&fast, &reference);
        }
    }

    #[test]
    fn distant_hot_entries_keep_distinct_compiled_plans() {
        let mut cache = PlanCache::default();
        let words = 1401;
        let pcs = [0, 128, 256, 512, 1400];
        for pc in pcs {
            let index = cache.index(pc, words).unwrap();
            assert_eq!(cache.slots[index].start.offset, usize::MAX);
            cache.slots[index].start.offset = pc;
        }
        for pc in pcs.into_iter().rev() {
            let index = cache.index(pc, words).unwrap();
            assert_eq!(cache.slots[index].start.offset, pc);
        }
        assert_eq!(cache.slots.len(), pcs.len());
    }

    #[test]
    fn sparse_program_offsets_share_a_bounded_index() {
        let mut cache = PlanCache::default();
        let first = cache.index(1, usize::MAX).unwrap();
        let colliding = cache.index(1 + MAX_PLAN_BUCKETS, usize::MAX).unwrap();
        assert_eq!(first, colliding);
        assert_eq!(cache.slots.len(), 1);
        assert_eq!(cache.by_pc.len(), MAX_PLAN_BUCKETS);
    }

    pub(super) fn vm(
        code: &[(u64, Option<i32>)],
        values: &[MaybeRelocatable],
        trace: bool,
    ) -> VirtualMachine {
        let mut vm = VirtualMachine::new(&VirtualMachineConfig::default());
        vm.add_memory_segment();
        vm.add_memory_segment();
        vm.add_memory_segment();
        let mut offset = 0;
        for &(word, immediate) in code {
            vm.insert_value((0, offset).into(), word).unwrap();
            vm.set_pc((0, offset).into());
            let decoded = CachedInstruction::new(vm.decode_current_instruction().unwrap());
            vm.instruction_cache.push(Some(decoded));
            if let Some(immediate) = immediate {
                vm.insert_value((0, offset + 1).into(), Felt252::from(immediate))
                    .unwrap();
                vm.instruction_cache.push(None);
            }
            offset += decoded.size();
        }
        vm.set_pc((0, 0).into());
        vm.load_data((1, 0).into(), values).unwrap();
        vm.segments.memory.data[1].reserve(64);
        vm.set_ap(values.len());
        vm.set_fp(values.len());
        if trace {
            vm.trace = Some(Vec::with_capacity(64).into());
        }
        vm
    }

    fn generic_until(
        vm: &mut VirtualMachine,
        stop: usize,
        hints: &RunHints<'_>,
    ) -> Result<(), VirtualMachineError> {
        while vm.get_pc() != (0, stop).into() && hints.range_for(vm.get_pc()).is_none() {
            assert!(vm.current_step < 100);
            let i = vm.decode_current_instruction()?;
            vm.run_instruction(&i)?;
        }
        Ok(())
    }

    #[test]
    fn compiled_ap_adjustments_preserve_trace_and_stop_before_new_stack_top() {
        const ADVANCE: u64 = 0x0407_8001_7fff_7fff;
        const JNZ_INC: u64 = 0x0a07_8001_7fff_7fff;
        let hints = RunHints::new(Vec::new(), &[]);
        for (word, delta, condition, expected_pc, expected_ap) in [
            (ADVANCE, 3, 0, 3, 5),
            (ADVANCE, -1, 0, 3, 1),
            (ADVANCE, 0, 0, 4, 3),
            (JNZ_INC, 3, 0, 3, 3),
            (JNZ_INC, 3, 1, 4, 3),
        ] {
            let code = [(COPY, None), (word, Some(delta)), (COPY, None)];
            let make = || vm(&code, &[condition.into()], true);
            let (mut fast, mut reference) = (make(), make());
            let mut plan = Plan::default();
            plan.compile(&fast, (0, 4).into(), &hints);
            let steps = if delta == 0 { 3 } else { 2 };
            assert_eq!(plan.rows.len(), steps);
            plan.execute(&mut fast, &mut Scratch::default(), false, steps)
                .unwrap();
            scalar_steps(&mut reference, steps);
            assert_same_state(&fast, &reference);
            assert_eq!(fast.get_pc(), (0, expected_pc).into());
            assert_eq!(fast.get_ap(), (1, expected_ap).into());
        }
    }

    #[test]
    fn read_only_add_checks_fall_back_for_deduction_or_failure() {
        // [ap - 3] = [ap - 2] + [ap - 1]
        const CHECK: u64 = 0x4030_7fff_7ffe_7ffd;
        let hints = RunHints::new(Vec::new(), &[]);
        let stop = (0, 1).into();
        for dst in [Some(9), None, Some(10)] {
            let make = || {
                let mut v = vm(&[(CHECK, None)], &[9.into(), 2.into(), 7.into()], true);
                v.segments.memory.data[1][0] =
                    dst.map_or(MemoryCell::NONE, |n| MemoryCell::new(n.into()));
                v
            };
            let (mut fast, mut reference) = (make(), make());
            let mut plan = Plan::default();
            plan.compile(&fast, stop, &hints);
            let committed = plan.execute(&mut fast, &mut Scratch::default(), false, 1);
            assert_eq!(committed.is_some(), dst == Some(9));
            let result = if committed.is_none() {
                assert_same_state(&fast, &reference);
                BlockEngine::default()
                    .run(&mut fast, stop, &hints)
                    .map(|_| ())
            } else {
                Ok(())
            };
            let expected = generic_until(&mut reference, 1, &hints);
            assert_eq!(format!("{result:?}"), format!("{expected:?}"));
            assert_same_state(&fast, &reference);
        }
    }

    #[test]
    fn chained_indirect_reads_commit_only_when_all_targets_exist() {
        // [ap] = [[ap - 1] + 2], then follow the newly loaded pointer at offset -1.
        const LOAD_PLUS_TWO: u64 = 0x4800_8002_7fff_8000;
        const LOAD_MINUS_ONE: u64 = 0x4800_7fff_7fff_8000;
        let code = [(LOAD_PLUS_TWO, None), (LOAD_MINUS_ONE, None)];
        let hints = RunHints::new(Vec::new(), &[]);
        let stop = (0, 2).into();
        for trace in [false, true] {
            let make = |present| {
                let mut v = vm(&code, &[(2, 0).into()], trace);
                v.insert_value((2, 2).into(), (2, 2)).unwrap();
                if present {
                    v.insert_value((2, 1).into(), 91u32).unwrap();
                }
                v
            };
            for present in [false, true] {
                let (mut fast, mut reference) = (make(present), make(present));
                let mut plan = Plan::default();
                plan.compile(&fast, stop, &hints);
                assert_eq!(plan.rows.len(), 2);
                let committed = plan.execute(&mut fast, &mut Scratch::default(), false, 2);
                assert_eq!(committed.is_some(), present);
                if present {
                    scalar_steps(&mut reference, 2);
                    assert_eq!(
                        *fast.get_integer((1, 2).into()).unwrap(),
                        Felt252::from(91u32)
                    );
                } else {
                    assert_same_state(&fast, &reference);
                    let got = BlockEngine::default()
                        .run(&mut fast, stop, &hints)
                        .unwrap_err();
                    let want = generic_until(&mut reference, 2, &hints).unwrap_err();
                    assert_eq!(format!("{got:?}"), format!("{want:?}"));
                    assert_eq!(fast.current_step, 1);
                }
                assert_same_state(&fast, &reference);
            }
            for budget in 0..=2 {
                let (mut fast, mut reference) = (make(true), make(true));
                let mut remaining = budget;
                let ran = BlockEngine::default()
                    .run_with_budget(&mut fast, stop, &hints, &mut remaining)
                    .unwrap();
                scalar_steps(&mut reference, budget);
                assert_eq!(ran, budget != 0);
                assert_eq!(remaining, 0);
                assert_same_state(&fast, &reference);
            }
        }
    }

    #[test]
    fn pointer_subtraction_requires_matching_segments() {
        let hints = RunHints::new(Vec::new(), &[]);
        let stop = (0, 1).into();
        for segment in [2, 3] {
            let make = || vm(&[(SUB, None)], &[(2, 1).into(), (segment, 0).into()], true);
            let (mut fast, mut reference) = (make(), make());
            let mut plan = Plan::default();
            plan.compile(&fast, stop, &hints);
            let committed = plan.execute(&mut fast, &mut Scratch::default(), false, 1);
            assert_eq!(committed.is_some(), segment == 2);
            if segment == 2 {
                scalar_steps(&mut reference, 1);
                assert_eq!(*fast.get_integer((1, 2).into()).unwrap(), Felt252::MAX);
            } else {
                assert_same_state(&fast, &reference);
                let got = BlockEngine::default()
                    .run(&mut fast, stop, &hints)
                    .unwrap_err();
                let want = generic_until(&mut reference, 1, &hints).unwrap_err();
                assert_eq!(format!("{got:?}"), format!("{want:?}"));
            }
            assert_same_state(&fast, &reference);
        }
    }

    #[test]
    fn symbolic_frames_resume_across_chunk_trace_limits_and_field_wrap() {
        let code = [
            (0x20780017fff7ffd, Some(4)),
            (0x480a7ffc7fff8000, None),
            (RET, None),
            (0x482a7ffc7ffb8000, None),
            (0x480a7ffc7fff8000, None),
            (0x48127ffe7fff8000, None),
            (0x482680017ffd8000, Some(-1)),
            (CALL, Some(-9)),
            (RET, None),
        ];
        let hints = RunHints::new(Vec::new(), &[]);
        for cap in [13, 4096] {
            let inputs = [
                Felt252::MAX.into(),
                Felt252::TWO.into(),
                273u32.into(),
                (1, 0).into(),
                (0, 12).into(),
            ];
            let make = || {
                let mut v = vm(&code, &inputs, true);
                v.segments.memory.data[1].reserve(4096);
                v.trace = Some(Vec::with_capacity(cap).into());
                v
            };
            let (mut fast, mut reference) = (make(), make());
            let mut plan = Plan::default();
            plan.compile(&fast, (0, 12).into(), &hints);
            let frames = plan.frame.as_ref().unwrap();
            frames.run(&mut fast, &plan, false, usize::MAX).unwrap();
            assert_eq!(fast.current_step, if cap == 13 { 12 } else { 1536 });
            let reference_step = |v: &mut VirtualMachine| {
                let i = v.decode_current_instruction().unwrap();
                v.run_instruction(&i).unwrap();
            };
            for _ in 0..fast.current_step {
                reference_step(&mut reference);
            }
            assert_same_state(&fast, &reference);
            BlockEngine::default()
                .run(&mut fast, (0, 12).into(), &hints)
                .unwrap();
            while reference.get_pc() != (0, 12).into() {
                reference_step(&mut reference);
            }
            assert_same_state(&fast, &reference);
        }
    }

    fn counted_program_rows(bytes: &[u8], proof_mode: bool) -> (usize, usize) {
        use crate::cairo_run::Cairo0RunConfig;
        use crate::hint_processor::builtin_hint_processor::builtin_hint_processor_definition::BuiltinHintProcessor;
        use crate::types::{layout_name::LayoutName, program::Program};
        use crate::vm::runners::cairo_runner::CairoRunner;
        induction::BULK_ROWS.with(|x| x.set(0));
        let program = Program::from_bytes(bytes, Some("main")).unwrap();
        let config = Cairo0RunConfig {
            layout: if proof_mode {
                LayoutName::starknet_with_keccak
            } else {
                LayoutName::all_cairo
            },
            trace_enabled: proof_mode,
            proof_mode,
            ..Default::default()
        }
        .run_config()
        .unwrap();
        let mut runner = CairoRunner::new(&program, &config);
        let stop = runner.initialize(false).unwrap();
        runner
            .run_until_pc(stop, &mut BuiltinHintProcessor::new_empty())
            .unwrap();
        (
            runner.vm.current_step,
            induction::BULK_ROWS.with(|x| x.get()),
        )
    }

    #[test]
    #[ignore = "measures dispatch coverage on full-size release benchmark inputs"]
    fn report_full_benchmark_dispatch() {
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../cairo_programs/benchmarks");
        for (name, recursive) in [
            ("big_fibonacci", true),
            ("poseidon_integration_benchmark", false),
        ] {
            let path = fixtures.join(format!("{name}.json"));
            let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let (total, bulk) = counted_program_rows(&bytes, true);
            eprintln!("full {name} unpadded_rows={total} bulk_rows={bulk}");
            if recursive {
                assert!(bulk * 10 > total * 8);
            } else {
                assert_eq!(bulk, 0);
            }
        }
    }

    #[test]
    fn sampled_real_recursive_program_coverage() {
        const COUNT: u32 = 8192;
        let (_, fib) = (0..COUNT).fold((Felt252::ONE, Felt252::ONE), |(a, b), _| (b, a + b));
        let factorial = (1..=COUNT).fold(Felt252::ONE, |v, n| v * Felt252::from(n));

        for (src, name, original_answer, expected) in [
            (
                include_bytes!("../../../../cairo_programs/proof_programs/fibonacci.json")
                    .as_slice(),
                "fibonacci",
                "0x90",
                fib,
            ),
            (
                include_bytes!("../../../../cairo_programs/proof_programs/factorial.json")
                    .as_slice(),
                "factorial",
                "0x375f00",
                factorial,
            ),
        ] {
            let mut json: serde_json::Value = serde_json::from_slice(src).unwrap();
            let words = json["data"].as_array_mut().unwrap();
            for (original, replacement) in [
                ("0xa", format!("0x{COUNT:x}")),
                (original_answer, format!("{expected:#x}")),
            ] {
                let mut matches = words.iter_mut().filter(|v| v.as_str() == Some(original));
                *matches.next().unwrap() = replacement.into();
                assert!(
                    matches.next().is_none(),
                    "{name} has two matches for {original}"
                );
            }
            for shifted in [false, true] {
                if shifted {
                    let words = json["data"].as_array_mut().unwrap();
                    let n = words.len();
                    let target = usize::from_str_radix(
                        words[3].as_str().unwrap().trim_start_matches("0x"),
                        16,
                    )
                    .unwrap();
                    words.extend_from_within(..);
                    words[3] = serde_json::Value::String(format!("0x{:x}", n + target));
                    let main = json["identifiers"]["__main__.main"]["pc"].as_u64().unwrap();
                    json["identifiers"]["__main__.main"]["pc"] =
                        serde_json::Value::from(main + n as u64);
                }
                let bytes = serde_json::to_vec(&json).unwrap();
                for proof_mode in [false, true] {
                    let (total, used) = counted_program_rows(&bytes, proof_mode);
                    assert!(
                        used * 10 > total * 6,
                        "{name} shifted={shifted} proof={proof_mode} unpadded_rows={total} bulk_rows={used}"
                    );
                }
            }
        }
    }

    #[test]
    fn symbolic_frames_reconstruct_two_distinct_recursive_transfers() {
        const INC_FP: u64 = 0x482680017ffd8000;
        const JNZ_AP: u64 = 0x020680017fff7fff;
        let hints = RunHints::new(Vec::new(), &[]);
        for trace in [false, true] {
            for step in [-1, -2] {
                for carry in [false, true] {
                    let mut code = vec![(JUMP, Some(2))];
                    let (inputs, end, rows, trips) = if carry {
                        code.extend([
                            (0x20780017fff7ffd, Some(4)),
                            (0x480a7ffc7fff8000, None),
                            (RET, None),
                            (0x482a7ffc7ffb8000, None),
                            (0x480a7ffc7fff8000, None),
                            (0x48127ffe7fff8000, None),
                            (INC_FP, Some(step)),
                            (CALL, Some(-9)),
                            (RET, None),
                        ]);
                        (
                            vec![
                                11u32.into(),
                                8u32.into(),
                                8u32.into(),
                                (1, 0).into(),
                                (0, 14).into(),
                            ],
                            14,
                            6,
                            8 / ((-step) as usize),
                        )
                    } else {
                        code.extend([
                            (INC_FP, Some(-1)),
                            (JNZ_AP, Some(4)),
                            (0x480a7ffd7fff8000, None),
                            (RET, None),
                            (INC_FP, Some(step)),
                            (CALL, Some(-8)),
                            (0x48527fff7ffd8000, None),
                            (RET, None),
                        ]);
                        (
                            vec![7u32.into(), (1, 0).into(), (0, 14).into()],
                            14,
                            4,
                            6 / ((-step) as usize),
                        )
                    };
                    let (mut fast, mut reference) =
                        (vm(&code, &inputs, trace), vm(&code, &inputs, trace));
                    fast.set_pc((0, 2).into());
                    reference.set_pc((0, 2).into());
                    let mut plan = Plan::default();
                    plan.compile(&fast, (0, end).into(), &hints);
                    let frames = plan.frame.as_ref().unwrap();
                    assert!(frames.run(&mut fast, &plan, false, usize::MAX).is_some());
                    assert_eq!(fast.current_step, trips * rows);
                    for _ in 0..fast.current_step {
                        let decoded = reference.decode_current_instruction().unwrap();
                        reference.run_instruction(&decoded).unwrap();
                    }
                    assert_same_state(&fast, &reference);
                    BlockEngine::default()
                        .run(&mut fast, (0, end).into(), &hints)
                        .unwrap();
                    generic_until(&mut reference, end, &hints).unwrap();
                    assert_same_state(&fast, &reference);
                }
            }
        }
    }

    #[test]
    fn symbolic_frames_defer_irregular_counts_capacity_and_entry_state() {
        let hints = RunHints::new(Vec::new(), &[]);
        let code = [
            (0x20780017fff7ffd, Some(3)),
            (RET, None),
            (0x482680017ffd8000, Some(-2)),
            (CALL, Some(-5)),
            (RET, None),
        ];
        for case in 0..7 {
            let make = || {
                let n = if case == 0 { 7 } else { 8u32 };
                let mut v = vm(&code, &[n.into(), (1, 0).into(), (0, 8).into()], true);
                match case {
                    1 => v.set_fp(2),
                    2 => v.current_step = usize::MAX - 4,
                    3 => v.trace = Some(Vec::with_capacity(2).into()),
                    4 => v.segments.memory.data[1][0] = MemoryCell::new((-1, 0).into()),
                    5 => v.segments.memory.data[1].shrink_to_fit(),
                    6 => v.segments.memory.data[1][0] = MemoryCell::new(Felt252::MAX.into()),
                    _ => {}
                }
                v
            };
            let (mut fast, reference) = (make(), make());
            let mut plan = Plan::default();
            plan.compile(&fast, (0, 8).into(), &hints);
            assert!(plan
                .frame
                .as_ref()
                .unwrap()
                .run(&mut fast, &plan, false, usize::MAX)
                .is_none());
            assert_same_state(&fast, &reference);
            let ranges = [None, None, None, Some((0, NonZeroUsize::new(1).unwrap()))];
            plan.compile(&fast, (0, 8).into(), &RunHints::new(Vec::new(), &ranges));
            assert!(plan.frame.is_none());
            plan.compile(&fast, (0, 3).into(), &hints);
            assert!(plan.frame.is_none());
        }
    }

    #[test]
    fn block_effects_match_generic_at_every_prefix_across_calls_and_branches() {
        let program = [
            (ADD, None),
            (COPY, None),
            (MUL, None),
            (CALL, Some(3)),
            (RET, None),
            (JNZ, Some(3)),
            (RET, None),
            (RET, None),
        ];
        let hints = RunHints::new(Vec::new(), &[]);
        for trace in [false, true] {
            for target in [1, 2, 3, 5, 6, 9] {
                let stack = [2u32.into(), 7u32.into()];
                let (mut fast, mut reference) =
                    (vm(&program, &stack, trace), vm(&program, &stack, trace));
                let mut engine = BlockEngine::default();
                assert!(engine.run(&mut fast, (0, target).into(), &hints).unwrap());
                generic_until(&mut reference, target, &hints).unwrap();
                assert_same_state(&fast, &reference);
                assert!(engine.program.slots[0].code_recorded);
                if target >= 5 {
                    let plan = &engine.program.slots[0];
                    assert!(plan.rows.len() >= 4);
                    assert_eq!(plan.outputs, 5);
                    assert!(matches!(plan.rows[3].action, Action::Call(6)));
                    assert!(matches!(plan.rows[1].action, Action::Copy(OUTPUT_BASE)));
                }
            }
        }
    }

    #[test]
    fn metered_plan_matches_scalar_at_row_boundaries() {
        let program = [(ADD, None), (COPY, None), (MUL, None)];
        let hints = RunHints::new(Vec::new(), &[]);
        for trace in [false, true] {
            for budget in 0..=3 {
                let make = || vm(&program, &[2u32.into(), 7u32.into()], trace);
                let (mut fast, mut reference) = (make(), make());
                let stop = (0, 3).into();
                let mut remaining = budget;
                let result = BlockEngine::default()
                    .run_with_budget(&mut fast, stop, &hints, &mut remaining)
                    .unwrap();
                for _ in 0..budget {
                    reference_step(&mut reference);
                }
                assert_eq!(fast.current_step, reference.current_step);
                assert_eq!(remaining, 0);
                assert_same_state(&fast, &reference);
                assert_eq!(result, budget != 0);
            }
        }

        fn reference_step(vm: &mut VirtualMachine) {
            let instruction = vm.decode_current_instruction().unwrap();
            vm.run_instruction(&instruction).unwrap();
        }
    }

    #[test]
    fn metered_frame_transfer_matches_scalar_at_batch_boundaries() {
        let code = [
            (JNZ, Some(4)),
            (0x480a7ffc7fff8000, None),
            (RET, None),
            (0x482a7ffc7ffb8000, None),
            (0x480a7ffc7fff8000, None),
            (0x48127ffe7fff8000, None),
            (0x482680017ffd8000, Some(-1)),
            (CALL, Some(-9)),
            (RET, None),
        ];
        let inputs = [
            11u32.into(),
            8u32.into(),
            8u32.into(),
            (1, 0).into(),
            (0, 14).into(),
        ];
        let hints = RunHints::new(Vec::new(), &[]);
        for trace in [false, true] {
            for budget in [0, 1, 5, 6, 7, 11, 12, 13] {
                let make = || {
                    let mut v = vm(&code, &inputs, trace);
                    v.segments.memory.data[1].reserve(4096);
                    v.trace = trace.then(|| Vec::with_capacity(4096).into());
                    v
                };
                let (mut fast, mut reference) = (make(), make());
                let stop = (0, 14).into();
                let mut remaining = budget;
                let result = BlockEngine::default()
                    .run_with_budget(&mut fast, stop, &hints, &mut remaining)
                    .unwrap();
                for _ in 0..budget {
                    let instruction = reference.decode_current_instruction().unwrap();
                    reference.run_instruction(&instruction).unwrap();
                }
                assert_eq!(fast.current_step, reference.current_step);
                assert_eq!(remaining, 0);
                assert_same_state(&fast, &reference);
                assert_eq!(result, budget != 0);
            }
        }
    }

    #[test]
    fn nested_calls_read_the_inner_return_link_through_fp_aliases() {
        // [ap] = [fp - 1], ap++. Both input addresses alias the inner return link.
        const COPY_FP: u64 = 0x480a7fff7fff8000;
        let program = [
            (CALL, Some(4)),
            (JUMP, Some(7)),
            (CALL, Some(3)),
            (RET, None),
            (COPY_FP, None),
            (RET, None),
        ];
        let hints = RunHints::new(Vec::new(), &[]);
        for trace in [false, true] {
            let stack = [0u32.into()];
            let (mut fast, mut reference) =
                (vm(&program, &stack, trace), vm(&program, &stack, trace));
            let mut engine = BlockEngine::default();
            assert!(engine.run(&mut fast, (0, 9).into(), &hints).unwrap());
            generic_until(&mut reference, 9, &hints).unwrap();
            assert_same_state(&fast, &reference);
            let plan = &engine.program.slots[0];
            assert!(plan.code_recorded);
            assert!(matches!(plan.rows[2].action, Action::Copy(reg) if reg == OUTPUT_BASE + 3));
            assert_eq!(fast.get_relocatable((1, 5).into()).unwrap(), (0, 6).into());
            assert_eq!(fast.current_step, 6);
        }
    }

    #[test]
    fn integer_saved_fp_replays_the_block_before_returning() {
        let program = [(COPY, None), (RET, None)];
        let hints = RunHints::new(Vec::new(), &[]);
        for trace in [false, true] {
            let stack = [17u32.into(), (0, 2).into()];
            let (mut fast, mut reference) =
                (vm(&program, &stack, trace), vm(&program, &stack, trace));
            let mut plan = Plan::default();
            plan.compile(&fast, (0, 2).into(), &hints);
            assert_eq!(plan.rows.len(), 2);
            assert!(plan
                .execute(&mut fast, &mut Scratch::default(), false, usize::MAX)
                .is_none());
            assert_same_state(&fast, &reference);
            let mut engine = BlockEngine::default();
            assert!(engine.run(&mut fast, (0, 2).into(), &hints).unwrap());
            generic_until(&mut reference, 2, &hints).unwrap();
            assert_same_state(&fast, &reference);
            assert!(!engine.program.slots[0].code_recorded);
            assert_eq!(fast.get_fp(), (1, 17).into());
            assert_eq!(fast.current_step, 2);
        }
    }

    #[test]
    fn block_respects_static_hint_and_target_after_untaken_branch() {
        let program = [(JNZ, Some(4)), (JUMP, Some(4)), (JUMP, Some(2))];
        let stack = [0u32.into()];
        let ranges = [None, None, Some((0, NonZeroUsize::new(1).unwrap()))];
        for hints in [
            RunHints::new(Vec::new(), &[]),
            RunHints::new(Vec::new(), &ranges),
        ] {
            let (mut fast, mut reference) =
                (vm(&program, &stack, true), vm(&program, &stack, true));
            BlockEngine::default()
                .run(&mut fast, (0, 6).into(), &hints)
                .unwrap();
            generic_until(&mut reference, 6, &hints).unwrap();
            assert_same_state(&fast, &reference);
        }
    }

    #[test]
    fn failed_block_restarts_before_any_visible_effect() {
        // Second instruction has a missing operand. The first must still commit exactly once.
        const MISSING: u64 = 0x480a80647fff8000;
        let program = [(COPY, None), (MISSING, None)];
        let stack = [1u32.into()];
        let (mut fast, mut reference) = (vm(&program, &stack, true), vm(&program, &stack, true));
        let hints = RunHints::new(Vec::new(), &[]);
        let mut plan = Plan::default();
        plan.compile(&fast, (0, 2).into(), &hints);
        assert!(plan
            .execute(&mut fast, &mut Scratch::default(), false, usize::MAX)
            .is_none());
        assert_same_state(&fast, &reference);
        let got = BlockEngine::default()
            .run(&mut fast, (0, 2).into(), &hints)
            .unwrap_err();
        let want = generic_until(&mut reference, 2, &hints).unwrap_err();
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
        assert_eq!(fast.current_step, 1);
        assert_same_state(&fast, &reference);
    }

    #[test]
    fn speculative_arithmetic_rejects_noncanonical_values_and_prefilled_stacks() {
        let program = [(COPY, None), (SUB, None)];
        let bad: MaybeRelocatable = Felt252::from_raw([0x0800_0000_0000_0012, 0, 0, 0]).into();
        let hints = RunHints::new(Vec::new(), &[]);
        for existing in [false, true] {
            let make = || {
                let mut vm = vm(&program, &[bad.clone(), bad.clone()], true);
                if existing {
                    vm.insert_value(vm.get_ap(), 5u32).unwrap();
                }
                vm
            };
            let (mut fast, reference) = (make(), make());
            let mut plan = Plan::default();
            plan.compile(&fast, (0, 2).into(), &hints);
            assert_eq!(plan.rows.len(), 2);
            assert!(plan
                .execute(&mut fast, &mut Scratch::default(), false, usize::MAX)
                .is_none());
            assert_same_state(&fast, &reference);
        }
    }

    #[test]
    fn initialized_program_words_are_required_before_reusing_access_marks() {
        let hints = RunHints::new(Vec::new(), &[]);
        let mut fast = vm(&[(COPY, None)], &[4u32.into()], true);
        fast.segments.memory.data[0][0] = MemoryCell::NONE;
        let mut plan = Plan::default();
        plan.compile(&fast, (0, 1).into(), &hints);
        assert!(plan.rows.is_empty());
    }

    #[test]
    fn compiled_real_programs_match_hint_and_instruction_reference() {
        use crate::cairo_run::Cairo0RunConfig;
        use crate::hint_processor::builtin_hint_processor::builtin_hint_processor_definition::BuiltinHintProcessor;
        use crate::types::{layout_name::LayoutName, program::Program};
        use crate::vm::runners::cairo_runner::CairoRunner;
        let cases: &[&[u8]] = &[
            include_bytes!("../../../../cairo_programs/fibonacci.json"),
            include_bytes!("../../../../cairo_programs/dict_squash.json"),
            include_bytes!("../../../../cairo_programs/memcpy_test.json"),
            include_bytes!("../../../../cairo_programs/relocate_temporary_segment_append.json"),
            include_bytes!("../../../../cairo_programs/poseidon_builtin.json"),
        ];
        for trace_enabled in [false, true] {
            for source in cases {
                let program = Program::from_bytes(source, Some("main")).unwrap();
                let config = Cairo0RunConfig {
                    layout: LayoutName::all_cairo,
                    trace_enabled,
                    ..Default::default()
                }
                .run_config()
                .unwrap();
                let mut fast = CairoRunner::new(&program, &config);
                let mut reference = CairoRunner::new(&program, &config);
                let stop = fast.initialize(false).unwrap();
                assert_eq!(stop, reference.initialize(false).unwrap());
                fast.run_until_pc(stop, &mut BuiltinHintProcessor::new_empty())
                    .unwrap();
                let mut processor = BuiltinHintProcessor::new_empty();
                let data = reference
                    .get_hint_data(
                        &program.shared_program_data.reference_manager,
                        &mut processor,
                    )
                    .unwrap();
                let mut hints = RunHints::new(
                    data,
                    &program.shared_program_data.hints_collection.hints_ranges,
                );
                while reference.vm.get_pc() != stop {
                    assert!(reference.vm.current_step < 20_000);
                    reference
                        .vm
                        .step_hint(&mut processor, &mut reference.exec_scopes, &mut hints)
                        .unwrap();
                    let instruction = reference.vm.decode_current_instruction().unwrap();
                    if reference.vm.skip_instruction_execution {
                        reference.vm.run_context.pc += instruction.size();
                        reference.vm.skip_instruction_execution = false;
                    } else {
                        reference.vm.run_instruction(&instruction).unwrap();
                    }
                }
                assert_same_state(&fast.vm, &reference.vm);
            }
        }
    }

    #[test]
    fn custom_hints_and_metered_processors_do_not_grant_an_unmetered_block_budget() {
        use crate::hint_processor::builtin_hint_processor::builtin_hint_processor_definition::{
            BuiltinHintProcessor, HintFunc,
        };
        use crate::vm::runners::cairo_runner::{ResourceTracker, RunResources};
        use std::{collections::HashMap, rc::Rc};
        let mut unlimited = BuiltinHintProcessor::new_empty();
        assert!(unlimited.allows_unmetered_blocks());
        unlimited.add_hint(
            "replace memory".into(),
            Rc::new(HintFunc(Box::new(|vm, _, _, _, _| {
                *vm = VirtualMachine::default();
                Ok(())
            }))),
        );
        assert!(!unlimited.allows_unmetered_blocks());
        let limited = BuiltinHintProcessor::new(HashMap::new(), RunResources::new(8));
        assert!(!limited.allows_unmetered_blocks());
    }
}
