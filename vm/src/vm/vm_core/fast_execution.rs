use super::{OperandsAddresses, VirtualMachine};
use std::borrow::Cow;
#[path = "block_engine.rs"]
mod block_engine;
pub(crate) use block_engine::BlockEngine;

const OTHER_INSTRUCTION_CACHE_SIZE: usize = 64;
use crate::{
    hint_processor::hint_processor_definition::{HintProcessor, RunHints},
    types::{
        instruction::{
            ApUpdate, FpUpdate, Instruction, Op1Addr, Opcode, OpcodeExtension, PcUpdate, Register,
            Res,
        },
        relocatable::Relocatable,
    },
    vm::{errors::vm_errors::VirtualMachineError, vm_memory::memory::MemoryCell},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecutionKind {
    Generic,
    AppendCopy,
    AppendAdd,
    AppendMul,
    AppendSub,
    AssertEqOp0,
    Call,
    Return,
    Jnz,
}

/// Private decoded IR: offsets are validated signed 16-bit values. Public instructions keep
/// their original representation; expansion is only needed by the general interpreter.
#[derive(Clone, Copy, Debug)]
pub(super) struct CachedInstruction {
    off0: i16,
    off1: i16,
    off2: i16,
    dst_register: Register,
    op0_register: Register,
    op1_addr: Op1Addr,
    res: Res,
    pc_update: PcUpdate,
    ap_update: ApUpdate,
    fp_update: FpUpdate,
    opcode: Opcode,
    opcode_extension: OpcodeExtension,
    kind: ExecutionKind,
}

#[derive(Clone, Copy)]
pub(super) struct CachedCodeInstruction {
    encoding: [u64; 4],
    instruction: CachedInstruction,
}

impl CachedInstruction {
    pub(super) fn new(i: Instruction) -> Self {
        let mut kind = ExecutionKind::Generic;
        if i.opcode_extension == OpcodeExtension::Stone {
            if i.opcode == Opcode::AssertEq
                && i.pc_update == PcUpdate::Regular
                && i.fp_update == FpUpdate::Regular
                && i.ap_update == ApUpdate::Add1
            {
                if i.dst_register == Register::AP && i.off0 == 0 {
                    kind = match i.res {
                        Res::Op1 => ExecutionKind::AppendCopy,
                        Res::Add => ExecutionKind::AppendAdd,
                        Res::Mul => ExecutionKind::AppendMul,
                        _ => ExecutionKind::Generic,
                    };
                } else if i.res == Res::Add
                    && i.op0_register == Register::AP
                    && i.off1 == 0
                    && i.op1_addr != Op1Addr::Op0
                {
                    kind = ExecutionKind::AppendSub;
                }
            } else if i.opcode == Opcode::Call
                && i.res == Res::Op1
                && i.pc_update == PcUpdate::JumpRel
                && i.op1_addr == Op1Addr::Imm
                && i.off2 == 1
            {
                kind = ExecutionKind::Call;
            } else if i.opcode == Opcode::AssertEq
                && i.res == Res::Op1
                && i.op1_addr == Op1Addr::Op0
                && i.pc_update == PcUpdate::Regular
                && i.fp_update == FpUpdate::Regular
                && i.ap_update == ApUpdate::Regular
            {
                kind = ExecutionKind::AssertEqOp0;
            } else if i.opcode == Opcode::Ret
                && i.op0_register == Register::FP
                && i.off1 == -1
                && i.ap_update == ApUpdate::Regular
            {
                kind = ExecutionKind::Return;
            } else if i.opcode == Opcode::NOp
                && i.pc_update == PcUpdate::Jnz
                && matches!(i.ap_update, ApUpdate::Regular | ApUpdate::Add1)
            {
                kind = ExecutionKind::Jnz;
            }
        }
        Self {
            off0: i.off0.try_into().expect("decoded offset fits i16"),
            off1: i.off1.try_into().expect("decoded offset fits i16"),
            off2: i.off2.try_into().expect("decoded offset fits i16"),
            dst_register: i.dst_register,
            op0_register: i.op0_register,
            op1_addr: i.op1_addr,
            res: i.res,
            pc_update: i.pc_update,
            ap_update: i.ap_update,
            fp_update: i.fp_update,
            opcode: i.opcode,
            opcode_extension: i.opcode_extension,
            kind,
        }
    }

    fn offset_range(self) -> (isize, isize) {
        super::instruction_offset_range(self.off0.into(), self.off1.into(), self.off2.into())
    }

    pub(super) fn size(self) -> usize {
        if self.op1_addr == Op1Addr::Imm {
            2
        } else {
            1
        }
    }

    #[inline(always)]
    fn stack_append(self) -> bool {
        matches!(
            self.kind,
            ExecutionKind::AppendCopy | ExecutionKind::AppendAdd | ExecutionKind::AppendMul
        ) && matches!(self.op1_addr, Op1Addr::AP | Op1Addr::FP | Op1Addr::Imm)
    }

    #[inline(always)]
    fn append_value(self, op0: MemoryCell, op1: MemoryCell) -> Option<MemoryCell> {
        Some(match self.kind {
            ExecutionKind::AppendCopy => op1.into_value_cell(),
            ExecutionKind::AppendAdd => match (op0.as_felt(), op1.as_felt()) {
                (Some(a), Some(b)) => MemoryCell::new((a + b).into()),
                (Some(a), None) => {
                    let value = (op1.as_relocatable()? + &a).ok()?;
                    MemoryCell::new(value.into())
                }
                (None, Some(b)) => {
                    let value = (op0.as_relocatable()? + &b).ok()?;
                    MemoryCell::new(value.into())
                }
                _ => return None,
            },
            ExecutionKind::AppendMul => {
                let (Some(a), Some(b)) = (op0.as_felt(), op1.as_felt()) else {
                    return None;
                };
                MemoryCell::new((a * b).into())
            }
            _ => unreachable!(),
        })
    }

    fn expand(self) -> Instruction {
        Instruction {
            off0: self.off0.into(),
            off1: self.off1.into(),
            off2: self.off2.into(),
            dst_register: self.dst_register,
            op0_register: self.op0_register,
            op1_addr: self.op1_addr,
            res: self.res,
            pc_update: self.pc_update,
            ap_update: self.ap_update,
            fp_update: self.fp_update,
            opcode: self.opcode,
            opcode_extension: self.opcode_extension,
        }
    }

    fn is_padding_loop(self) -> bool {
        self.off0 == -1
            && self.off1 == -1
            && self.off2 == 1
            && self.dst_register == Register::FP
            && self.op0_register == Register::FP
            && self.op1_addr == Op1Addr::Imm
            && self.res == Res::Op1
            && self.pc_update == PcUpdate::JumpRel
            && self.ap_update == ApUpdate::Regular
            && self.fp_update == FpUpdate::Regular
            && self.opcode == Opcode::NOp
            && self.opcode_extension == OpcodeExtension::Stone
    }
}

impl VirtualMachine {
    /// Keep a custom resource tracker on the instruction boundary, including the
    /// final successful step before a stop, a hint, or a failing instruction.
    pub(crate) fn run_metered_region(
        &mut self,
        stop: Relocatable,
        hints: &RunHints<'_>,
        processor: &mut dyn HintProcessor,
    ) -> Result<bool, VirtualMachineError> {
        #[cfg(feature = "test_utils")]
        if self.hooks.is_some() {
            return Ok(false);
        }
        if self.skip_instruction_execution || hints.has_extensions() {
            return Ok(false);
        }
        let code_len = self.segments.memory.data.first().map_or(0, Vec::len);
        let ready = |pc: Relocatable| {
            pc.segment_index == 0
                && pc != stop
                && pc.offset < code_len
                && hints
                    .static_ranges
                    .get(pc.offset)
                    .is_none_or(Option::is_none)
        };
        if !ready(self.run_context.pc) {
            return Ok(false);
        }
        loop {
            let pc = self.run_context.pc.offset;
            if let Some(instruction) = self.instruction_cache.get(pc).copied().flatten() {
                if instruction.stack_append()
                    && self
                        .instruction_cache
                        .get(pc + instruction.size())
                        .copied()
                        .flatten()
                        .is_some_and(CachedInstruction::stack_append)
                {
                    if self.run_stack_sequence(instruction, ready, processor)? {
                        return Ok(true);
                    }
                    // The tracker already admitted the first instruction the sequence declined.
                    self.step_instruction()?;
                } else {
                    self.run_cached_instruction(instruction)
                        .inspect_err(|_| self.instruction_cache.clear())?;
                }
            } else {
                self.step_instruction()?;
            }
            processor.consume_step();
            if !ready(self.run_context.pc) {
                return Ok(true);
            }
            if processor.consumed() {
                return Err(VirtualMachineError::UnfinishedExecution);
            }
        }
    }

    /// Run straight-line stack appends with the code and stack borrowed once. A false result
    /// leaves the next instruction admitted by the resource tracker for ordinary dispatch.
    fn run_stack_sequence(
        &mut self,
        mut instruction: CachedInstruction,
        ready: impl Fn(Relocatable) -> bool,
        processor: &mut dyn HintProcessor,
    ) -> Result<bool, VirtualMachineError> {
        let Some((code, stack)) = self.segments.memory.program_and_unvalidated_stack() else {
            return Ok(false);
        };
        if stack.len() != self.run_context.ap {
            return Ok(false);
        }
        loop {
            // Grow through the ordinary instruction path at its precise allocation boundary.
            if stack.len() == stack.capacity() {
                break;
            }
            let ap = self.run_context.ap;
            let fp = self.run_context.fp;
            let pc = self.run_context.pc.offset;
            let op0_base = match instruction.op0_register {
                Register::AP => ap,
                Register::FP => fp,
            };
            let Some(op0_index) = op0_base.checked_add_signed(instruction.off1.into()) else {
                break;
            };
            let Some(op0) = stack.get(op0_index).and_then(|c| c.local_value()) else {
                break;
            };
            let (source, offset, immediate) = match instruction.op1_addr {
                Op1Addr::AP => (&stack[..], ap, false),
                Op1Addr::FP => (&stack[..], fp, false),
                Op1Addr::Imm if instruction.off2 == 1 => (&code[..], pc, true),
                _ => break,
            };
            let Some(op1_index) = offset.checked_add_signed(instruction.off2.into()) else {
                break;
            };
            let Some(op1) = source.get(op1_index).and_then(|c| c.local_value()) else {
                break;
            };
            let Some(value) = instruction.append_value(op0, op1) else {
                break;
            };
            stack.push(value);
            Self::record_registers(&self.run_context, &mut self.trace);
            super::extend_offset_range(&mut self.rc_limits, instruction.offset_range());
            stack[ap].mark_accessed();
            stack[op0_index].mark_accessed();
            if immediate {
                code[op1_index].mark_accessed();
            } else {
                stack[op1_index].mark_accessed();
            }
            code[pc].mark_accessed();
            self.run_context.ap = ap + 1;
            self.run_context.pc.offset = pc + instruction.size();
            self.current_step += 1;
            processor.consume_step();
            if !ready(self.run_context.pc) {
                return Ok(true);
            }
            if processor.consumed() {
                return Err(VirtualMachineError::UnfinishedExecution);
            }
            let Some(next) = self
                .instruction_cache
                .get(self.run_context.pc.offset)
                .copied()
                .flatten()
            else {
                break;
            };
            if !next.stack_append() {
                break;
            }
            instruction = next;
        }
        Ok(false)
    }

    /// After one ordinary, hint-free step, repeat an unchanged proof-padding state.
    pub(crate) fn try_repeat_padding(&mut self, steps: usize) -> bool {
        let pc = self.run_context.pc;
        if self.skip_instruction_execution || pc.segment_index != 0 {
            return false;
        }
        let Some(instruction) = self.instruction_cache.get(pc.offset).copied().flatten() else {
            return false;
        };
        if !instruction.is_padding_loop() {
            return false;
        }
        let Some(op0_addr) = self.register_address(Register::FP, -1) else {
            return false;
        };
        let Ok(immediate_addr) = pc + 1 else {
            return false;
        };
        if self.segments.memory.get_local_cell(op0_addr).is_none()
            || self
                .segments
                .memory
                .get_local_cell(immediate_addr)
                .and_then(|cell| cell.as_felt())
                != Some(crate::Felt252::ZERO)
        {
            return false;
        }
        let Some(final_step) = self.current_step.checked_add(steps) else {
            return false;
        };
        let Some(trace) = &mut self.trace else {
            self.current_step = final_step;
            return true;
        };
        if trace.len().checked_add(steps).is_none() {
            return false;
        }
        let entry = super::TraceEntry {
            pc,
            ap: self.run_context.ap,
            fp: self.run_context.fp,
        };
        let mut remaining = steps;
        while remaining != 0 {
            // Preserve ordinary push growth points and the completed prefix on allocation failure.
            let chunk = remaining.min(trace.capacity() - trace.len());
            trace.extend_repeated_in_capacity(entry.clone(), chunk);
            self.current_step += chunk;
            remaining -= chunk;
            if remaining != 0 {
                trace.push(entry.clone());
                self.current_step += 1;
                remaining -= 1;
            }
        }
        true
    }

    /// The decoded IR depends only on the instruction word, not its segment or PC.
    /// This bounded memo validates the entire word even after public memory replacement.
    #[inline(always)]
    pub(super) fn fetch_other_instruction(
        &mut self,
    ) -> Result<CachedInstruction, VirtualMachineError> {
        let slot = self.run_context.pc.offset % OTHER_INSTRUCTION_CACHE_SIZE;
        let encoding = self
            .segments
            .memory
            .get_local_cell(self.run_context.pc)
            .and_then(|cell| cell.as_felt())
            .map(|felt| felt.to_raw());
        if let Some(encoding) = encoding {
            if let Some(Some(cached)) = self.other_instruction_cache.get(slot) {
                if cached.encoding == encoding {
                    return Ok(cached.instruction);
                }
            }
        }
        self.decode_other_instruction(encoding, slot)
    }

    #[inline(never)]
    fn decode_other_instruction(
        &mut self,
        encoding: Option<[u64; 4]>,
        slot: usize,
    ) -> Result<CachedInstruction, VirtualMachineError> {
        let instruction = CachedInstruction::new(self.decode_current_instruction()?);
        if let Some(encoding) = encoding {
            if self.other_instruction_cache.is_empty() {
                if self
                    .other_instruction_cache
                    .try_reserve_exact(OTHER_INSTRUCTION_CACHE_SIZE)
                    .is_err()
                {
                    return Ok(instruction);
                }
                self.other_instruction_cache
                    .resize(OTHER_INSTRUCTION_CACHE_SIZE, None);
            }
            self.other_instruction_cache[slot] = Some(CachedCodeInstruction {
                encoding,
                instruction,
            });
        }
        Ok(instruction)
    }

    #[inline(always)]
    pub(super) fn run_cached_instruction(
        &mut self,
        instruction: CachedInstruction,
    ) -> Result<(), VirtualMachineError> {
        let handled = match instruction.kind {
            ExecutionKind::AppendCopy | ExecutionKind::AppendAdd | ExecutionKind::AppendMul => {
                self.try_append_instruction(instruction)?
            }
            ExecutionKind::AppendSub => self.try_append_sub(instruction)?,
            ExecutionKind::AssertEqOp0 => self.try_assert_eq_op0(instruction)?,
            ExecutionKind::Call => self.try_call_instruction(instruction)?,
            ExecutionKind::Return => self.try_return_instruction(instruction),
            ExecutionKind::Jnz => self.try_jnz_instruction(instruction),
            ExecutionKind::Generic => false,
        };
        if handled {
            return Ok(());
        }
        self.run_instruction(&instruction.expand())
    }

    #[inline(always)]
    fn register_address(&self, register: Register, offset: i16) -> Option<Relocatable> {
        let base = match register {
            Register::AP => self.run_context.ap,
            Register::FP => self.run_context.fp,
        };
        Some((1, base.checked_add_signed(offset.into())?).into())
    }

    #[inline(always)]
    fn op1_address(&self, instruction: CachedInstruction, op0: MemoryCell) -> Option<Relocatable> {
        match instruction.op1_addr {
            Op1Addr::AP => self.register_address(Register::AP, instruction.off2),
            Op1Addr::FP => self.register_address(Register::FP, instruction.off2),
            Op1Addr::Imm if instruction.off2 == 1 => (self.run_context.pc + 1usize).ok(),
            Op1Addr::Op0 => {
                let base = op0.as_relocatable()?;
                Some(
                    (
                        base.segment_index,
                        base.offset.checked_add_signed(instruction.off2.into())?,
                    )
                        .into(),
                )
            }
            _ => None,
        }
    }

    #[inline(always)]
    fn record_cached_instruction(
        &mut self,
        instruction: CachedInstruction,
        addresses: OperandsAddresses,
    ) {
        self.record_instruction(
            instruction.off0.into(),
            instruction.off1.into(),
            instruction.off2.into(),
            &addresses,
        );
    }

    fn try_append_instruction(
        &mut self,
        instruction: CachedInstruction,
    ) -> Result<bool, VirtualMachineError> {
        let Some(op0_addr) = self.register_address(instruction.op0_register, instruction.off1)
        else {
            return Ok(false);
        };
        let Some(op0) = self.segments.memory.get_local_cell(op0_addr) else {
            return Ok(false);
        };
        let Some(op1_addr) = self.op1_address(instruction, op0) else {
            return Ok(false);
        };
        let Some(op1) = self.segments.memory.get_local_cell(op1_addr) else {
            return Ok(false);
        };
        let Some(value) = instruction.append_value(op0, op1) else {
            return Ok(false);
        };
        self.append_and_advance(
            instruction,
            OperandsAddresses {
                dst_addr: self.run_context.get_ap(),
                op0_addr,
                op1_addr,
            },
            value,
        )
    }

    fn try_append_sub(
        &mut self,
        instruction: CachedInstruction,
    ) -> Result<bool, VirtualMachineError> {
        // The generic interpreter asks builtins to deduce a missing op0 before subtracting.
        if self.execution_segment_has_builtin() {
            return Ok(false);
        }
        let Some(dst_addr) = self.register_address(instruction.dst_register, instruction.off0)
        else {
            return Ok(false);
        };
        let Some(op1_addr) = self.op1_address(instruction, MemoryCell::NONE) else {
            return Ok(false);
        };
        let memory = &self.segments.memory;
        // Existing op0 values use addition in the generic interpreter. Do not
        // speculatively subtract raw field values unless op0 is truly absent.
        if memory
            .data
            .get(1)
            .is_none_or(|stack| stack.len() != self.run_context.ap)
        {
            return Ok(false);
        }
        let Some(dst) = memory
            .get_local_cell(dst_addr)
            .and_then(|cell| cell.as_felt())
        else {
            return Ok(false);
        };
        let Some(op1) = memory
            .get_local_cell(op1_addr)
            .and_then(|cell| cell.as_felt())
        else {
            return Ok(false);
        };
        self.append_and_advance(
            instruction,
            OperandsAddresses {
                dst_addr,
                op0_addr: self.run_context.get_ap(),
                op1_addr,
            },
            MemoryCell::new((dst - op1).into()),
        )
    }

    fn try_assert_eq_op0(
        &mut self,
        instruction: CachedInstruction,
    ) -> Result<bool, VirtualMachineError> {
        let Some(dst_addr) = self.register_address(instruction.dst_register, instruction.off0)
        else {
            return Ok(false);
        };
        let Some(op0_addr) = self.register_address(instruction.op0_register, instruction.off1)
        else {
            return Ok(false);
        };
        let Some(op0) = self.segments.memory.get_local_cell(op0_addr) else {
            return Ok(false);
        };
        let Some(op1_addr) = self.op1_address(instruction, op0) else {
            return Ok(false);
        };
        if op1_addr.segment_index < 0 {
            return Ok(false);
        }
        let Ok(next_pc) = self.run_context.pc + instruction.size() else {
            return Ok(false);
        };
        let memory = &self.segments.memory;
        let dst = memory.get(&dst_addr).map(Cow::into_owned);
        let op1 = memory.get(&op1_addr).map(Cow::into_owned);
        let mismatch = match (dst, op1) {
            (None, None) => return Ok(false),
            (None, Some(value)) => {
                self.segments.memory.insert(dst_addr, &value)?;
                None
            }
            (Some(dst), None) => {
                // Commit builtin deduction before testing equality, as the
                // general operand solver does on a failing assertion.
                if let Some(value) = self.deduce_memory_cell(op1_addr)? {
                    self.segments.memory.insert(op1_addr, &value)?;
                    (dst != value).then_some((dst, value))
                } else {
                    self.segments.memory.insert(op1_addr, &dst)?;
                    None
                }
            }
            (Some(dst), Some(op1)) => (dst != op1).then_some((dst, op1)),
        };
        if let Some(values) = mismatch {
            return Err(VirtualMachineError::DiffAssertValues(Box::new(values)));
        }
        self.record_cached_instruction(
            instruction,
            OperandsAddresses {
                dst_addr,
                op0_addr,
                op1_addr,
            },
        );
        self.run_context.pc = next_pc;
        self.current_step += 1;
        Ok(true)
    }

    #[inline(always)]
    fn append_and_advance(
        &mut self,
        instruction: CachedInstruction,
        addresses: OperandsAddresses,
        value: MemoryCell,
    ) -> Result<bool, VirtualMachineError> {
        let Some(next_ap) = self.run_context.ap.checked_add(1) else {
            return Ok(false);
        };
        let Ok(next_pc) = self.run_context.pc + instruction.size() else {
            return Ok(false);
        };
        if !self
            .segments
            .memory
            .try_append_execution(self.run_context.ap, &[value])?
        {
            return Ok(false);
        }
        self.record_cached_instruction(instruction, addresses);
        self.run_context.ap = next_ap;
        self.run_context.pc = next_pc;
        self.current_step += 1;
        Ok(true)
    }

    fn execution_segment_has_builtin(&self) -> bool {
        self.builtin_runners
            .iter()
            .chain(&self.simulated_builtin_runners)
            .any(|b| b.base() == 1)
    }

    fn try_call_instruction(
        &mut self,
        instruction: CachedInstruction,
    ) -> Result<bool, VirtualMachineError> {
        // A custom builtin at the stack segment takes precedence over return-PC deduction.
        if self.execution_segment_has_builtin() {
            return Ok(false);
        }
        let Ok(op1_addr) = self.run_context.pc + 1 else {
            return Ok(false);
        };
        let Some(offset) = self
            .segments
            .memory
            .get_local_cell(op1_addr)
            .and_then(|c| c.as_felt())
        else {
            return Ok(false);
        };
        let Ok(return_pc) = self.run_context.pc + instruction.size() else {
            return Ok(false);
        };
        let Some(next_ap) = self.run_context.ap.checked_add(2) else {
            return Ok(false);
        };
        let Ok(next_pc) = self.relative_jump(&offset) else {
            return Ok(false);
        };
        let ap = self.run_context.get_ap();
        let cells = [
            MemoryCell::new(self.run_context.get_fp().into()),
            MemoryCell::new(return_pc.into()),
        ];
        if !self
            .segments
            .memory
            .try_append_execution(ap.offset, &cells)?
        {
            return Ok(false);
        }
        self.record_cached_instruction(
            instruction,
            OperandsAddresses {
                dst_addr: ap,
                op0_addr: (1, ap.offset + 1).into(),
                op1_addr,
            },
        );
        self.run_context.fp = next_ap;
        self.run_context.ap = next_ap;
        self.run_context.pc = next_pc;
        self.current_step += 1;
        Ok(true)
    }

    fn try_return_instruction(&mut self, instruction: CachedInstruction) -> bool {
        let Some(dst_addr) = self.register_address(Register::FP, instruction.off0) else {
            return false;
        };
        let Some(op1_addr) = self.register_address(Register::FP, instruction.off2) else {
            return false;
        };
        let Some(fp) = self
            .segments
            .memory
            .get_local_cell(dst_addr)
            .and_then(|c| c.as_relocatable())
        else {
            return false;
        };
        let Some(pc) = self
            .segments
            .memory
            .get_local_cell(op1_addr)
            .and_then(|c| c.as_relocatable())
        else {
            return false;
        };
        self.record_cached_instruction(
            instruction,
            OperandsAddresses {
                dst_addr,
                op0_addr: op1_addr,
                op1_addr,
            },
        );
        self.run_context.fp = fp.offset;
        self.run_context.pc = pc;
        self.current_step += 1;
        true
    }

    fn try_jnz_instruction(&mut self, instruction: CachedInstruction) -> bool {
        let increment = usize::from(instruction.ap_update == ApUpdate::Add1);
        let Some(next_ap) = self.run_context.ap.checked_add(increment) else {
            return false;
        };
        let Some(dst_addr) = self.register_address(instruction.dst_register, instruction.off0)
        else {
            return false;
        };
        let Some(dst) = self.segments.memory.get_local_cell(dst_addr) else {
            return false;
        };
        let Some(op0_addr) = self.register_address(instruction.op0_register, instruction.off1)
        else {
            return false;
        };
        let Some(op0) = self.segments.memory.get_local_cell(op0_addr) else {
            return false;
        };
        let Some(op1_addr) = self.op1_address(instruction, op0) else {
            return false;
        };
        let Some(op1) = self.segments.memory.get_local_cell(op1_addr) else {
            return false;
        };
        let next_pc = if dst.as_felt().is_some_and(|f| f == crate::Felt252::ZERO) {
            self.run_context.pc + instruction.size()
        } else {
            let Some(offset) = op1.as_felt() else {
                return false;
            };
            self.relative_jump(&offset)
        };
        let Ok(next_pc) = next_pc else { return false };
        self.record_cached_instruction(
            instruction,
            OperandsAddresses {
                dst_addr,
                op0_addr,
                op1_addr,
            },
        );
        self.run_context.ap = next_ap;
        self.run_context.pc = next_pc;
        self.current_step += 1;
        true
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        cairo_run::Cairo0RunConfig,
        hint_processor::{
            builtin_hint_processor::builtin_hint_processor_definition::BuiltinHintProcessor,
            hint_processor_definition::RunHints,
        },
        types::{layout_name::LayoutName, program::Program, relocatable::MaybeRelocatable},
        vm::{
            decoding::decoder::decode_instruction,
            errors::memory_errors::MemoryError,
            runners::{
                builtin_runner::{BuiltinRunner, RangeCheckBuiltinRunner},
                cairo_runner::CairoRunner,
            },
            vm_core::VirtualMachineConfig,
            vm_memory::memory::ValidationRule,
        },
        Felt252,
    };

    pub(crate) fn assert_same_state(fast: &VirtualMachine, reference: &VirtualMachine) {
        assert_eq!(fast.get_pc(), reference.get_pc());
        assert_eq!(fast.get_ap(), reference.get_ap());
        assert_eq!(fast.get_fp(), reference.get_fp());
        assert_eq!(fast.current_step, reference.current_step);
        assert_eq!(fast.trace, reference.trace);
        assert_eq!(fast.rc_limits, reference.rc_limits);
        assert_eq!(
            fast.skip_instruction_execution,
            reference.skip_instruction_execution
        );
        assert_eq!(
            fast.extended_resource_counter,
            reference.extended_resource_counter
        );
        assert_eq!(fast.segments.memory.data, reference.segments.memory.data);
        assert_eq!(
            fast.segments.memory.temp_data,
            reference.segments.memory.temp_data
        );
        assert_eq!(
            fast.segments.memory.relocation_rules,
            reference.segments.memory.relocation_rules
        );
        for (index, segment) in fast.segments.memory.data.iter().enumerate() {
            for offset in 0..segment.len() {
                let addr = (index as isize, offset).into();
                assert_eq!(
                    fast.segments.memory.validated_addresses.contains(&addr),
                    reference
                        .segments
                        .memory
                        .validated_addresses
                        .contains(&addr)
                );
            }
        }
    }

    #[test]
    fn padding_batch_preserves_state_and_trace_growth() {
        const PADDING: u128 = 0x10780017fff7fff;
        for trace in [false, true] {
            for steps in [0, 1, 2, 3, 7, 8, 31, 64, 257] {
                let mut fast = fixture(PADDING, &[Some(7u32.into())], 1, 1, trace);
                let mut reference = fixture(PADDING, &[Some(7u32.into())], 1, 1, trace);
                fast.segments
                    .memory
                    .delete_unaccessed((0, 1).into())
                    .unwrap();
                reference
                    .segments
                    .memory
                    .delete_unaccessed((0, 1).into())
                    .unwrap();
                fast.insert_value((0, 1).into(), 0).unwrap();
                reference.insert_value((0, 1).into(), 0).unwrap();
                fast.step_instruction().unwrap();
                reference.step_instruction().unwrap();
                assert!(fast.try_repeat_padding(steps));
                for _ in 0..steps {
                    reference.step_instruction().unwrap();
                }
                assert_same_state(&fast, &reference);
                assert_eq!(
                    fast.trace.as_ref().map(|trace| trace.capacity()),
                    reference.trace.as_ref().map(|trace| trace.capacity())
                );
            }
        }
    }

    #[test]
    fn padding_batch_overflow_guards_preserve_state() {
        const PADDING: u128 = 0x10780017fff7fff;
        let mut vm = fixture(PADDING, &[Some(7u32.into())], 1, 1, true);
        vm.segments.memory.delete_unaccessed((0, 1).into()).unwrap();
        vm.insert_value((0, 1).into(), 0).unwrap();
        vm.step_instruction().unwrap();
        vm.current_step = usize::MAX;
        let trace = vm.trace.clone();
        assert!(!vm.try_repeat_padding(1));
        assert_eq!(vm.current_step, usize::MAX);
        assert_eq!(vm.trace, trace);
        vm.current_step = 0;
        assert!(!vm.try_repeat_padding(usize::MAX));
        assert_eq!(vm.current_step, 0);
        assert_eq!(vm.trace, trace);
    }

    fn compare_instruction(make_vm: impl Fn() -> VirtualMachine, code: u128, expected_fast: bool) {
        let instruction = decode_instruction(code).unwrap();
        let mut fast = make_vm();
        let mut reference = make_vm();
        let cached = CachedInstruction::new(instruction);
        assert_eq!(cached.expand(), instruction);
        let handled = match cached.kind {
            ExecutionKind::AppendCopy | ExecutionKind::AppendAdd | ExecutionKind::AppendMul => {
                fast.try_append_instruction(cached)
            }
            ExecutionKind::AppendSub => fast.try_append_sub(cached),
            ExecutionKind::AssertEqOp0 => fast.try_assert_eq_op0(cached),
            ExecutionKind::Call => fast.try_call_instruction(cached),
            ExecutionKind::Return => Ok(fast.try_return_instruction(cached)),
            ExecutionKind::Jnz => Ok(fast.try_jnz_instruction(cached)),
            ExecutionKind::Generic => Ok(false),
        };
        assert_eq!(
            handled.as_ref().ok().copied(),
            Some(expected_fast),
            "code={code:#x}"
        );
        let actual = if handled.unwrap() {
            Ok(())
        } else {
            fast.run_instruction(&instruction)
        };
        let expected = reference.run_instruction(&instruction);
        assert_eq!(
            actual.as_ref().map_err(|e| format!("{e:?}")),
            expected.as_ref().map_err(|e| format!("{e:?}")),
            "code={code:#x}"
        );
        assert_same_state(&fast, &reference);
    }

    fn fixture(
        code: u128,
        stack: &[Option<MaybeRelocatable>],
        ap: usize,
        fp: usize,
        trace: bool,
    ) -> VirtualMachine {
        let mut vm = VirtualMachine::new(&VirtualMachineConfig {
            trace_enabled: trace,
            ..Default::default()
        });
        for _ in 0..4 {
            vm.add_memory_segment();
        }
        vm.insert_value((0, 0).into(), Felt252::from(code)).unwrap();
        vm.insert_value((0, 1).into(), Felt252::ONE).unwrap();
        vm.segments.memory.data[1].resize(stack.len(), MemoryCell::NONE);
        for (index, value) in stack.iter().enumerate() {
            if let Some(value) = value {
                vm.insert_value((1, index).into(), value).unwrap();
            }
        }
        vm.set_ap(ap);
        vm.set_fp(fp);
        vm
    }

    #[test]
    fn common_instructions_match_generic_engine() {
        const COPY: u128 = 0x48127fff7fff8000;
        const ADD: u128 = 0x48307fff7ffe8000;
        const MUL: u128 = 0x48507fff7ffe8000;
        const CALL: u128 = 0x1104800180018000;
        const RET: u128 = 0x208b7fff7fff7ffe;
        const JNZ: u128 = 0x020780017fff7fff;
        const JNZ_INC: u128 = 0x0a0680017fff8000;
        for trace in [false, true] {
            let values: [MaybeRelocatable; 5] = [
                Felt252::ZERO.into(),
                Felt252::MAX.into(),
                (2, 7).into(),
                Felt252::from_raw([1 << 60, 0, 0, 0]).into(),
                Felt252::from_raw([MemoryCell::RELOCATABLE_MASK | (1 << 60), 123, 2, 7]).into(),
            ];
            for value in values {
                compare_instruction(
                    || fixture(COPY, &[Some(value.clone())], 1, 1, trace),
                    COPY,
                    true,
                );
            }
            let pairs: [(MaybeRelocatable, MaybeRelocatable); 3] = [
                (Felt252::ONE.into(), Felt252::TWO.into()),
                ((2, 7).into(), Felt252::ONE.into()),
                (Felt252::MAX.into(), (2, 7).into()),
            ];
            for (a, b) in pairs {
                compare_instruction(
                    || fixture(ADD, &[Some(a.clone()), Some(b.clone())], 2, 2, trace),
                    ADD,
                    true,
                );
            }
            compare_instruction(
                || fixture(MUL, &[Some(7u32.into()), Some(11u32.into())], 2, 2, trace),
                MUL,
                true,
            );
            compare_instruction(|| fixture(CALL, &[], 0, 0, trace), CALL, true);
            compare_instruction(
                || {
                    fixture(
                        RET,
                        &[Some((1, 0).into()), Some((3, 0).into())],
                        2,
                        2,
                        trace,
                    )
                },
                RET,
                true,
            );
            let destinations: [MaybeRelocatable; 3] =
                [Felt252::ZERO.into(), Felt252::ONE.into(), (2, 0).into()];
            for dst in destinations {
                // A hint can prefill the condition at AP before the branch advances it.
                compare_instruction(
                    || fixture(JNZ_INC, &[Some(7.into()), Some(dst.clone())], 1, 1, trace),
                    JNZ_INC,
                    true,
                );
                compare_instruction(
                    || fixture(JNZ, &[Some(dst.clone())], 1, 1, trace),
                    JNZ,
                    true,
                );
            }
        }
    }

    #[test]
    fn assert_eq_op0_decoded_step_matches_generic_and_exercises_fast_kind() {
        // [ap + 1] = [[ap + 0]], with both source cells present.
        const ASSERT_OP0: u128 = 0x4000800080008001;
        let make = || {
            let mut vm = fixture(
                ASSERT_OP0,
                &[None, Some((2, 0).into()), Some(7u32.into())],
                1,
                1,
                true,
            );
            vm.insert_value((2, 0).into(), 7u32).unwrap();
            vm
        };
        let mut fast = make();
        let mut reference = make();
        let cached = CachedInstruction::new(decode_instruction(ASSERT_OP0).unwrap());
        assert_eq!(cached.kind, ExecutionKind::AssertEqOp0);
        compare_step(&mut fast, &mut reference);
        assert_same_state(&fast, &reference);
    }

    #[test]
    fn assert_eq_op0_mismatch_reports_error_without_step_or_trace_effects() {
        const ASSERT_OP0: u128 = 0x4000800080008001;
        let mut vm = fixture(
            ASSERT_OP0,
            &[None, Some((2, 0).into()), Some(8u32.into())],
            1,
            1,
            true,
        );
        vm.insert_value((2, 0).into(), 7u32).unwrap();
        let before = (vm.get_pc(), vm.current_step, vm.trace.clone());
        let err = vm.step_instruction().unwrap_err();
        assert!(matches!(err, VirtualMachineError::DiffAssertValues(_)));
        assert_eq!((vm.get_pc(), vm.current_step, vm.trace), before);
    }

    #[test]
    fn assert_eq_op0_deduction_branches_match_generic() {
        const ASSERT_OP0: u128 = 0x4000800080008001;
        // Destination present, op1 absent: generic semantics infer op1 from dst.
        let mut fast = fixture(
            ASSERT_OP0,
            &[None, Some((2, 0).into()), Some(7u32.into())],
            1,
            1,
            true,
        );
        let mut reference = fixture(
            ASSERT_OP0,
            &[None, Some((2, 0).into()), Some(7u32.into())],
            1,
            1,
            true,
        );
        compare_step(&mut fast, &mut reference);
        assert_eq!(
            fast.get_integer((2, 0).into()).unwrap().as_ref(),
            &Felt252::from(7u32)
        );

        // op1 present, destination absent: generic semantics infer destination.
        let mut fast = fixture(ASSERT_OP0, &[None, Some((2, 0).into()), None], 1, 1, true);
        let mut reference = fixture(ASSERT_OP0, &[None, Some((2, 0).into()), None], 1, 1, true);
        fast.insert_value((2, 0).into(), 7u32).unwrap();
        reference.insert_value((2, 0).into(), 7u32).unwrap();
        compare_step(&mut fast, &mut reference);
        assert_eq!(
            fast.get_integer((1, 2).into()).unwrap().as_ref(),
            &Felt252::from(7u32)
        );
    }

    #[test]
    fn assert_eq_op0_missing_pointer_and_target_overflow_fall_back_identically() {
        const ASSERT_OP0: u128 = 0x4000800080008001;
        let mut fast = fixture(ASSERT_OP0, &[None, None, Some(7u32.into())], 1, 1, true);
        let mut reference = fixture(ASSERT_OP0, &[None, None, Some(7u32.into())], 1, 1, true);
        let actual = fast.step_instruction();
        let expected = reference_step(&mut reference);
        assert_eq!(
            actual.as_ref().map_err(|e| format!("{e:?}")),
            expected.as_ref().map_err(|e| format!("{e:?}"))
        );
        assert_same_state(&fast, &reference);

        // off2=+1 and a max-offset pointer must return false before effects.
        const ASSERT_OP0_PLUS_ONE: u128 = 0x4000800180008001;
        let mut fast = fixture(
            ASSERT_OP0_PLUS_ONE,
            &[None, Some((2, usize::MAX).into()), Some(7u32.into())],
            1,
            1,
            true,
        );
        let mut reference = fixture(
            ASSERT_OP0_PLUS_ONE,
            &[None, Some((2, usize::MAX).into()), Some(7u32.into())],
            1,
            1,
            true,
        );
        let actual = fast.step_instruction();
        let expected = reference_step(&mut reference);
        assert_eq!(
            actual.as_ref().map_err(|e| format!("{e:?}")),
            expected.as_ref().map_err(|e| format!("{e:?}"))
        );
        assert_same_state(&fast, &reference);
    }

    #[test]
    fn assert_eq_op0_bitwise_deduction_inserts_before_diff_error() {
        use crate::vm::runners::builtin_runner::BitwiseBuiltinRunner;
        const ASSERT_OP0: u128 = 0x4000800080008001;
        let make = || {
            let mut vm = fixture(
                ASSERT_OP0,
                &[None, Some((2, 2).into()), Some(99u32.into())],
                1,
                1,
                true,
            );
            let mut builtin = BitwiseBuiltinRunner::new(Some(8), true);
            builtin.base = 2;
            vm.builtin_runners.push(builtin.into());
            vm.insert_value((2, 0).into(), 2u32).unwrap();
            vm.insert_value((2, 1).into(), 7u32).unwrap();
            vm
        };
        let mut fast = make();
        let mut reference = make();
        assert!(fast
            .segments
            .memory
            .get(&Relocatable::from((2, 2)))
            .is_none());
        assert!(reference
            .segments
            .memory
            .get(&Relocatable::from((2, 2)))
            .is_none());
        let actual = fast.step_instruction();
        let expected = reference_step(&mut reference);
        assert_eq!(
            actual.as_ref().map_err(|e| format!("{e:?}")),
            expected.as_ref().map_err(|e| format!("{e:?}"))
        );
        assert!(matches!(
            actual,
            Err(VirtualMachineError::DiffAssertValues(_))
        ));
        assert_eq!(
            fast.get_integer((2, 2).into()).unwrap().as_ref(),
            &Felt252::from(2u32)
        );
        assert_eq!(
            reference.get_integer((2, 2).into()).unwrap().as_ref(),
            &Felt252::from(2u32)
        );
        assert_same_state(&fast, &reference);
    }

    #[test]
    fn assert_eq_op0_validator_failure_after_insert_matches_generic() {
        const ASSERT_OP0: u128 = 0x4000800080008001;
        let make = || {
            let mut vm = fixture(
                ASSERT_OP0,
                &[None, Some((2, 5).into()), Some(7u32.into())],
                1,
                1,
                true,
            );
            vm.segments.memory.add_validation_rule(
                2,
                ValidationRule(Box::new(|_, addr| {
                    Err(MemoryError::ExpectedInteger(Box::new(addr)))
                })),
            );
            vm
        };
        let mut fast = make();
        let mut reference = make();
        let actual = fast.step_instruction();
        let expected = reference_step(&mut reference);
        assert_eq!(
            actual.as_ref().map_err(|e| format!("{e:?}")),
            expected.as_ref().map_err(|e| format!("{e:?}"))
        );
        assert!(matches!(actual, Err(VirtualMachineError::Memory(_))));
        assert_eq!(
            fast.get_integer((2, 5).into()).unwrap().as_ref(),
            &Felt252::from(7u32)
        );
        assert_same_state(&fast, &reference);
    }

    #[test]
    fn assert_eq_op0_temporary_pointer_and_populated_alias_match_generic() {
        const ASSERT_OP0: u128 = 0x4000800080008001;
        let make = || {
            let mut vm = fixture(
                ASSERT_OP0,
                &[None, Some((-1, 0).into()), Some(7u32.into())],
                1,
                1,
                true,
            );
            vm.add_temporary_segment();
            vm.add_relocation_rule((-1, 0).into(), (2, 5).into())
                .unwrap();
            vm.insert_value((2, 5).into(), 7u32).unwrap();
            vm
        };
        let mut fast = make();
        let mut reference = make();
        let actual = fast.step_instruction();
        let expected = reference_step(&mut reference);
        assert_eq!(
            actual.as_ref().map_err(|e| format!("{e:?}")),
            expected.as_ref().map_err(|e| format!("{e:?}"))
        );
        assert_same_state(&fast, &reference);
    }

    fn metered_runner(vm: VirtualMachine) -> CairoRunner {
        let config = Cairo0RunConfig::default().run_config().unwrap();
        let mut runner = CairoRunner::new(&Program::default(), &config);
        runner.vm = vm;
        runner
    }

    #[test]
    fn metered_runner_matches_every_prefix_and_fallback() {
        use crate::vm::runners::cairo_runner::{ResourceTracker, RunResources};
        const COPY: u128 = 0x48127fff7fff8000;
        const ADD: u128 = 0x48307fff7ffe8000;
        const MUL: u128 = 0x48507fff7ffe8000;
        const ADD_IMMEDIATE: u128 = 0x482480017fff8000;
        const COPY_MISSING: u128 = 0x481280647fff8000;
        let programs: &[&[u128]] = &[
            &[COPY, ADD, MUL, ADD_IMMEDIATE, 7],
            &[ADD_IMMEDIATE, 3, COPY, MUL],
            &[COPY, COPY_MISSING],
        ];
        for &words in programs {
            for trace in [false, true] {
                for (budget, callbacks) in itertools::iproduct!(1..=5, [false, true]) {
                    let make_vm = || {
                        let mut vm = fixture(
                            words[0],
                            &[Some(2u32.into()), Some(3u32.into())],
                            2,
                            2,
                            trace,
                        );
                        vm.segments.memory.data[0].clear();
                        for (i, &word) in words.iter().enumerate() {
                            vm.insert_value((0, i).into(), Felt252::from(word)).unwrap();
                        }
                        vm.segments.memory.data[1].reserve(words.len());
                        vm.instruction_cache.resize(words.len(), None);
                        let mut pc = 0;
                        while pc < words.len() {
                            vm.set_pc((0, pc).into());
                            let instruction =
                                CachedInstruction::new(vm.decode_current_instruction().unwrap());
                            vm.instruction_cache[pc] = Some(instruction);
                            pc += instruction.size();
                        }
                        vm.set_pc((0, 0).into());
                        vm
                    };
                    let (mut fast, mut reference) = (metered_runner(make_vm()), make_vm());
                    let resources =
                        || BuiltinHintProcessor::new(Default::default(), RunResources::new(budget));
                    let (mut tracker, mut reference_tracker) = (resources(), resources());
                    if callbacks {
                        use crate::hint_processor::builtin_hint_processor::builtin_hint_processor_definition::HintFunc;
                        tracker.add_hint(
                            "unused override".into(),
                            std::rc::Rc::new(HintFunc(Box::new(|_, _, _, _, _| unreachable!()))),
                        );
                    }
                    let actual = fast.run_until_pc((0, words.len()).into(), &mut tracker);
                    let expected = loop {
                        if reference.run_context.pc.offset == words.len() {
                            break Ok(());
                        }
                        if reference_tracker.consumed() {
                            break Err(VirtualMachineError::UnfinishedExecution);
                        }
                        if let Err(e) = reference_step(&mut reference) {
                            break Err(e);
                        }
                        reference_tracker.consume_step();
                    };
                    assert_eq!(
                        format!("{actual:?}"),
                        format!("{expected:?}"),
                        "{words:x?} budget {budget}, callbacks {callbacks}"
                    );
                    assert_eq!(tracker.run_resources(), reference_tracker.run_resources());
                    assert_same_state(&fast.vm, &reference);
                }
            }
        }
    }

    #[test]
    fn fused_stack_leaves_observable_writes_to_the_ordinary_path() {
        const COPY: u128 = 0x48127fff7fff8000;
        let cached = CachedInstruction::new(decode_instruction(COPY).unwrap());
        for case in 0..4 {
            let mut fast = fixture(COPY, &[Some(7u32.into())], 1, 1, true);
            fast.segments.memory.data[1].reserve(2);
            match case {
                0 => fast.segments.memory.data[1].shrink_to_fit(),
                1 => fast.segments.memory.data[1].push(MemoryCell::NONE),
                2 => fast
                    .segments
                    .memory
                    .add_validation_rule(1, ValidationRule(Box::new(|_, addr| Ok(vec![addr])))),
                3 => {
                    fast.segments.memory.data[1][0] = MemoryCell::new((-1, 0).into());
                }
                _ => unreachable!(),
            }
            let memory = fast.segments.memory.data.clone();
            assert!(!fast
                .run_stack_sequence(
                    cached,
                    |pc| pc.offset < 1,
                    &mut BuiltinHintProcessor::new_empty()
                )
                .unwrap());
            assert_eq!(fast.segments.memory.data, memory);
            assert_eq!(fast.current_step, 0);
            assert_eq!(fast.run_context.pc.offset, 0);
            assert!(fast.trace.unwrap().is_empty());
        }
    }

    #[test]
    fn metered_stack_writes_match_the_interpreter() {
        const COPY: u128 = 0x48127fff7fff8000;
        for case in 0..4 {
            let make_vm = || {
                let mut fast = fixture(COPY, &[Some(7u32.into())], 1, 1, true);
                fast.segments.memory.data[1].reserve(2);
                match case {
                    0 => fast.segments.memory.data[1].shrink_to_fit(),
                    1 => fast.segments.memory.data[1].push(MemoryCell::NONE),
                    2 => fast
                        .segments
                        .memory
                        .add_validation_rule(1, ValidationRule(Box::new(|_, addr| Ok(vec![addr])))),
                    3 => {
                        fast.segments.memory.data[1][0] = MemoryCell::new((-1, 0).into());
                    }
                    _ => unreachable!(),
                }
                fast
            };
            let mut runner = metered_runner(make_vm());
            let mut reference = make_vm();
            let mut processor = BuiltinHintProcessor::new(
                Default::default(),
                crate::vm::runners::cairo_runner::RunResources::new(1),
            );
            let actual = runner.run_until_pc((0, 1).into(), &mut processor);
            let expected = reference_step(&mut reference);
            assert_eq!(
                format!("{actual:?}"),
                format!("{expected:?}"),
                "case {case}"
            );
            assert_same_state(&runner.vm, &reference);
        }
    }

    #[test]
    fn comparison_subtraction_matches_generic_engine() {
        // The FP form is the loop comparison from linear_search.
        const FP: u128 = 0x48297ffc80007ffd;
        const AP: u128 = 0x48307ffe80007fff;
        const IMM: u128 = 0x4824800180007fff;
        const SAME_INPUT: u128 = 0x48307fff80007fff;
        const MISSING_OP1_AT_AP: u128 = 0x4830800080007fff;
        const MISSING_DST_AT_FP: u128 = 0x48297ffe80008000;
        const INVALID_IMMEDIATE: u128 = 0x4824800080007fff;
        for trace in [false, true] {
            for code in [FP, AP, IMM, SAME_INPUT] {
                let inputs = [Some(Felt252::MAX.into()), Some(Felt252::ZERO.into())];
                compare_instruction(|| fixture(code, &inputs, 2, 4, trace), code, true);
            }
            for code in [MISSING_OP1_AT_AP, MISSING_DST_AT_FP, INVALID_IMMEDIATE] {
                let inputs = [Some(2u32.into()), Some(7u32.into())];
                compare_instruction(|| fixture(code, &inputs, 2, 2, trace), code, false);
            }
            for stack in [
                vec![None, Some(7u32.into())],
                vec![Some(2u32.into()), None],
                vec![Some(2u32.into()), Some(7u32.into()), None],
                vec![Some(2u32.into()), Some(7u32.into()), Some(5u32.into())],
                vec![Some(2u32.into()), Some(7u32.into()), Some(6u32.into())],
                vec![Some((2, 0).into()), Some((2, 1).into())],
            ] {
                compare_instruction(|| fixture(AP, &stack, 2, 2, trace), AP, false);
            }
            compare_instruction(
                || {
                    let stack = [Some(2u32.into()), Some((-1, 0).into())];
                    let mut vm = fixture(AP, &stack, 2, 2, trace);
                    vm.add_temporary_segment();
                    vm.segments
                        .memory
                        .add_relocation_rule((-1, 0).into(), 7u32.into())
                        .unwrap();
                    vm
                },
                AP,
                false,
            );
            // On PC overflow the generic engine has already written op0, recorded the
            // instruction, and advanced AP. Falling back must preserve that prefix.
            compare_instruction(
                || {
                    let stack = [Some(2u32.into()), Some(7u32.into())];
                    let mut vm = fixture(AP, &stack, 2, 2, trace);
                    vm.set_pc((0, usize::MAX).into());
                    vm
                },
                AP,
                false,
            );
        }
    }

    #[test]
    fn comparison_subtraction_does_not_evaluate_existing_op0() {
        const SUB: u128 = 0x48307ffe80007fff;
        for trace in [false, true] {
            let stack = [
                Some(Felt252::from_raw([0x0fff_ffff_ffff_ffff, 0, 0, 0]).into()),
                Some(Felt252::ZERO.into()),
                Some(Felt252::ZERO.into()),
            ];
            // Generic execution uses the supplied op0. Speculative subtraction of
            // this raw, noncanonical op1 would panic under debug assertions.
            compare_instruction(|| fixture(SUB, &stack, 2, 2, trace), SUB, false);
        }
    }

    #[test]
    fn comparison_subtraction_preserves_builtin_and_validation_side_effects() {
        use crate::vm::runners::builtin_runner::BitwiseBuiltinRunner;

        const SUB: u128 = 0x48307ffe80007fff;
        for trace in [false, true] {
            for simulated in [false, true] {
                compare_instruction(
                    || {
                        let stack = [Some(2u32.into()), Some(7u32.into())];
                        let mut vm = fixture(SUB, &stack, 2, 2, trace);
                        // Bitwise deduces 2 & 7 = 2 at [ap] before AssertEq can deduce 7 - 2.
                        // Its result is inserted even though the subsequent assertion fails.
                        let mut builtin = BitwiseBuiltinRunner::new(Some(8), true);
                        builtin.base = 1;
                        if simulated {
                            vm.simulated_builtin_runners.push(builtin.into());
                        } else {
                            vm.builtin_runners.push(builtin.into());
                        }
                        vm
                    },
                    SUB,
                    false,
                );
            }
            for fail in [false, true] {
                compare_instruction(
                    || {
                        let stack = [Some(2u32.into()), Some(7u32.into())];
                        let mut vm = fixture(SUB, &stack, 2, 2, trace);
                        vm.segments.memory.add_validation_rule(
                            1,
                            ValidationRule(Box::new(move |memory, addr| {
                                assert_eq!(addr, (1, 2).into());
                                assert_eq!(*memory.get_integer(addr)?, Felt252::from(5));
                                if fail {
                                    return Err(MemoryError::ExpectedInteger(Box::new(addr)));
                                }
                                Ok(vec![addr])
                            })),
                        );
                        vm
                    },
                    SUB,
                    false,
                );
            }
        }
    }

    #[test]
    fn guards_and_failure_side_effects_match_generic_engine() {
        const COPY: u128 = 0x48127fff7fff8000;
        const CALL: u128 = 0x1104800180018000;
        const RET: u128 = 0x208b7fff7fff7ffe;
        for trace in [false, true] {
            // Already initialized destinations, missing sources, and non-contiguous stack.
            for stack in [
                vec![Some(1u32.into()), Some(1u32.into())],
                vec![Some(1u32.into()), Some(2u32.into())],
                vec![None, Some(1u32.into())],
            ] {
                compare_instruction(|| fixture(COPY, &stack, 1, 1, trace), COPY, false);
            }
            compare_instruction(
                || fixture(COPY, &[Some(1u32.into())], 3, 3, trace),
                COPY,
                false,
            );
            compare_instruction(
                || fixture(RET, &[Some(0u32.into()), Some((3, 0).into())], 2, 2, trace),
                RET,
                false,
            );
            compare_instruction(
                || {
                    let mut vm = fixture(CALL, &[], 0, 0, trace);
                    vm.delete_unaccessed((0, 1).into()).unwrap();
                    vm.insert_value((0, 1).into(), Felt252::MAX).unwrap();
                    vm
                },
                CALL,
                false,
            );
            for fail_offset in [0, 1] {
                compare_instruction(
                    || {
                        let mut vm = fixture(CALL, &[], 0, 0, trace);
                        vm.segments.memory.add_validation_rule(
                            1,
                            ValidationRule(Box::new(move |memory, addr| {
                                if addr.offset == 1 {
                                    assert!(memory.get(&Relocatable::from((1, 0))).is_none());
                                }
                                if addr.offset == fail_offset {
                                    return Err(MemoryError::ExpectedInteger(Box::new(addr)));
                                }
                                Ok(vec![addr])
                            })),
                        );
                        vm
                    },
                    CALL,
                    false,
                );
            }
            for simulated in [false, true] {
                compare_instruction(
                    || {
                        let mut vm = fixture(CALL, &[], 0, 0, trace);
                        let mut builtin =
                            BuiltinRunner::RangeCheck(RangeCheckBuiltinRunner::new(Some(8), true));
                        let mut builtin_segments =
                            crate::vm::vm_memory::memory_segments::MemorySegmentManager::new();
                        builtin_segments.add();
                        builtin.initialize_segments(&mut builtin_segments);
                        assert_eq!(builtin.base(), 1);
                        if simulated {
                            vm.simulated_builtin_runners.push(builtin);
                        } else {
                            vm.builtin_runners.push(builtin);
                        }
                        vm
                    },
                    CALL,
                    false,
                );
            }
            for mapped in [false, true] {
                compare_instruction(
                    || {
                        let mut vm = fixture(COPY, &[Some((-1, 0).into())], 1, 1, trace);
                        vm.add_temporary_segment();
                        if mapped {
                            vm.segments
                                .memory
                                .add_relocation_rule((-1, 0).into(), (2, 5).into())
                                .unwrap();
                        }
                        vm
                    },
                    COPY,
                    false,
                );
            }
        }
    }

    #[test]
    fn compiled_programs_match_generic_engine_at_every_step() {
        let programs: &[&[u8]] = &[
            include_bytes!("../../../../cairo_programs/fibonacci.json"),
            include_bytes!("../../../../cairo_programs/dict.json"),
            include_bytes!("../../../../cairo_programs/dict_squash.json"),
            include_bytes!("../../../../cairo_programs/memcpy_test.json"),
            include_bytes!("../../../../cairo_programs/poseidon_builtin.json"),
            include_bytes!("../../../../cairo_programs/relocate_segments.json"),
            include_bytes!("../../../../cairo_programs/relocate_temporary_segment_append.json"),
        ];
        for trace_enabled in [false, true] {
            for external in [false, true] {
                for bytes in programs {
                    let program = Program::from_bytes(bytes, Some("main")).unwrap();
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
                    let mut fast_processor = BuiltinHintProcessor::new_empty();
                    let mut reference_processor = BuiltinHintProcessor::new_empty();
                    let references = &program.shared_program_data.reference_manager;
                    let ranges = &program.shared_program_data.hints_collection.hints_ranges;
                    let mut fast_hints = RunHints::new(
                        fast.get_hint_data(references, &mut fast_processor).unwrap(),
                        ranges,
                    );
                    let mut reference_hints = RunHints::new(
                        reference
                            .get_hint_data(references, &mut reference_processor)
                            .unwrap(),
                        ranges,
                    );
                    if external {
                        let data: Vec<_> = program.iter_data().cloned().collect();
                        for (runner, hints) in [
                            (&mut fast, &mut fast_hints),
                            (&mut reference, &mut reference_hints),
                        ] {
                            let entrypoint = runner.vm.get_pc().offset;
                            let code = runner.vm.add_memory_segment();
                            runner.vm.load_data(code, &data).unwrap();
                            runner.vm.set_pc((code + entrypoint).unwrap());
                            for (offset, range) in ranges.iter().enumerate() {
                                if let Some(range) = range {
                                    hints.insert_range((code.segment_index, offset).into(), *range);
                                }
                            }
                        }
                    }
                    let mut steps = 0;
                    while fast.vm.get_pc() != end {
                        assert!(steps < 20_000, "differential program exceeded step bound");
                        let result = fast.vm.step(
                            &mut fast_processor,
                            &mut fast.exec_scopes,
                            &mut fast_hints,
                            #[cfg(feature = "test_utils")]
                            &program.constants,
                        );
                        let expected = reference
                            .vm
                            .step_hint(
                                &mut reference_processor,
                                &mut reference.exec_scopes,
                                &mut reference_hints,
                            )
                            .and_then(|()| {
                                let instruction = reference.vm.decode_current_instruction()?;
                                if reference.vm.skip_instruction_execution {
                                    reference.vm.run_context.pc += instruction.size();
                                    reference.vm.skip_instruction_execution = false;
                                    Ok(())
                                } else {
                                    reference.vm.run_instruction(&instruction)
                                }
                            });
                        assert_eq!(
                            result.as_ref().map_err(|e| format!("{e:?}")),
                            expected.as_ref().map_err(|e| format!("{e:?}")),
                            "at step {steps}"
                        );
                        result.unwrap();
                        assert_same_state(&fast.vm, &reference.vm);
                        steps += 1;
                    }
                }
            }
        }
    }

    #[test]
    fn decoded_ir_is_compact() {
        assert!(core::mem::size_of::<CachedInstruction>() <= 16);
        assert!(core::mem::size_of::<Option<CachedInstruction>>() <= 16);
        assert!(core::mem::size_of::<Option<CachedCodeInstruction>>() <= 48);
    }

    fn reference_step(vm: &mut VirtualMachine) -> Result<(), VirtualMachineError> {
        let instruction = vm.decode_current_instruction()?;
        if vm.skip_instruction_execution {
            vm.run_context.pc += instruction.size();
            vm.skip_instruction_execution = false;
            Ok(())
        } else {
            vm.run_instruction(&instruction)
        }
    }

    fn compare_step(fast: &mut VirtualMachine, reference: &mut VirtualMachine) {
        let actual = fast.step_instruction();
        let expected = reference_step(reference);
        assert_eq!(
            actual.as_ref().map_err(|e| format!("{e:?}")),
            expected.as_ref().map_err(|e| format!("{e:?}"))
        );
        actual.unwrap();
        assert_same_state(fast, reference);
    }

    #[test]
    fn non_program_cache_tracks_words_and_memory_replacement() {
        const ADD: u128 = 0x482480017fff8000;
        const MUL: u128 = 0x484480017fff8000;
        for trace in [false, true] {
            for segment in [2, -1] {
                let make_vm = |code| {
                    let mut vm = fixture(code, &[Some(2u32.into())], 1, 1, trace);
                    if segment < 0 {
                        vm.add_temporary_segment();
                    }
                    vm.insert_value((segment, 0).into(), Felt252::from(code))
                        .unwrap();
                    vm.insert_value((segment, 1).into(), Felt252::ONE).unwrap();
                    vm
                };
                let mut fast = make_vm(ADD);
                let mut reference = make_vm(ADD);
                for _ in 0..32 {
                    fast.set_pc((segment, 0).into());
                    reference.set_pc((segment, 0).into());
                    compare_step(&mut fast, &mut reference);
                }
                assert!(fast.other_instruction_cache[0].is_some());
                fast.segments.memory = make_vm(MUL).segments.memory;
                reference.segments.memory = make_vm(MUL).segments.memory;
                fast.set_ap(1);
                fast.set_fp(1);
                fast.set_pc((segment, 0).into());
                reference.set_ap(1);
                reference.set_fp(1);
                reference.set_pc((segment, 0).into());
                compare_step(&mut fast, &mut reference);
                assert_eq!(
                    fast.get_integer((1, 1).into()).unwrap().as_ref(),
                    &Felt252::TWO
                );
            }
        }
    }

    #[test]
    fn non_program_cache_handles_skipped_and_replaced_code() {
        const ADD: u128 = 0x482480017fff8000;
        const MUL: u128 = 0x484480017fff8000;
        let make_vm = || {
            let mut vm = fixture(ADD, &[Some(2u32.into())], 1, 1, true);
            vm.insert_value((2, 0).into(), Felt252::from(ADD)).unwrap();
            vm.insert_value((2, 1).into(), Felt252::from(3)).unwrap();
            vm.set_pc((2, 0).into());
            vm.skip_instruction_execution = true;
            vm
        };
        let mut fast = make_vm();
        let mut reference = make_vm();
        compare_step(&mut fast, &mut reference);
        for vm in [&mut fast, &mut reference] {
            vm.delete_unaccessed((2, 0).into()).unwrap();
            vm.insert_value((2, 0).into(), Felt252::from(MUL)).unwrap();
            vm.set_pc((2, 0).into());
        }
        compare_step(&mut fast, &mut reference);
        assert_eq!(
            fast.get_integer((1, 1).into()).unwrap().as_ref(),
            &Felt252::from(6)
        );
    }

    #[test]
    fn non_program_cache_stays_bounded_at_sparse_pc() {
        const ADD: u128 = 0x482480017fff8000;
        const OFFSET: usize = 16_000;
        let make_vm = || {
            let mut vm = fixture(ADD, &[Some(2u32.into())], 1, 1, true);
            vm.insert_value((2, OFFSET).into(), Felt252::from(ADD))
                .unwrap();
            vm.insert_value((2, OFFSET + 1).into(), Felt252::ONE)
                .unwrap();
            vm.set_pc((2, OFFSET).into());
            vm
        };
        let mut fast = make_vm();
        let mut reference = make_vm();
        compare_step(&mut fast, &mut reference);
        assert_eq!(
            fast.other_instruction_cache.len(),
            OTHER_INSTRUCTION_CACHE_SIZE
        );
    }

    #[test]
    fn non_program_cache_does_not_hide_relocated_code_or_missing_cells() {
        const ADD: u128 = 0x482480017fff8000;
        const MUL: u128 = 0x484480017fff8000;
        let make_vm = || {
            let mut vm = fixture(ADD, &[Some(2u32.into())], 1, 1, true);
            vm.insert_value((2, 0).into(), Felt252::from(ADD)).unwrap();
            vm.insert_value((2, 1).into(), Felt252::ONE).unwrap();
            vm.set_pc((2, 0).into());
            vm
        };
        for mode in 0..3 {
            let mut fast = make_vm();
            let mut reference = make_vm();
            compare_step(&mut fast, &mut reference);
            for vm in [&mut fast, &mut reference] {
                vm.segments.memory = make_vm().segments.memory;
                vm.set_ap(1);
                vm.set_fp(1);
                vm.set_pc((2, 0).into());
                vm.segments.memory.data[2][0] = if mode == 2 {
                    MemoryCell::NONE
                } else {
                    MemoryCell::new((-1, 0).into())
                };
                if mode == 0 {
                    vm.segments
                        .memory
                        .relocation_rules
                        .insert(0, Felt252::from(MUL).into());
                }
            }
            let actual = fast.step_instruction();
            let expected = reference_step(&mut reference);
            assert_eq!(
                actual.as_ref().map_err(|e| format!("{e:?}")),
                expected.as_ref().map_err(|e| format!("{e:?}"))
            );
            assert_eq!(actual.is_ok(), mode == 0);
            assert_same_state(&fast, &reference);
        }
    }

    #[test]
    fn decoded_ir_roundtrips_valid_flag_combinations() {
        for extension in 0..4u128 {
            for flags in 0..0x8000u128 {
                for offsets in [0x800180018000u128, 0x7fff7fff7ffe, 0xffff80000000] {
                    let encoded = (extension << 63) | (flags << 48) | offsets;
                    if let Ok(instruction) = decode_instruction(encoded) {
                        let cached = CachedInstruction::new(instruction);
                        assert_eq!(cached.expand(), instruction);
                    }
                }
            }
        }
    }

    #[test]
    fn range_limits_preserve_empty_singleton_and_extremes() {
        let program = Program::from_bytes(
            include_bytes!("../../../../cairo_programs/fibonacci.json"),
            Some("main"),
        )
        .unwrap();
        let config = Cairo0RunConfig::default().run_config().unwrap();
        let mut runner = CairoRunner::new(&program, &config);
        assert_eq!(runner.get_perm_range_check_limits(), None);
        let addresses = OperandsAddresses {
            dst_addr: (1, 0).into(),
            op0_addr: (1, 0).into(),
            op1_addr: (1, 0).into(),
        };
        runner.vm.record_instruction(
            i16::MIN.into(),
            i16::MIN.into(),
            i16::MIN.into(),
            &addresses,
        );
        assert_eq!(runner.get_perm_range_check_limits(), Some((0, 0)));
        runner
            .vm
            .record_instruction(i16::MAX.into(), 0, i16::MIN.into(), &addresses);
        assert_eq!(runner.get_perm_range_check_limits(), Some((0, 65535)));
        let mut runner = CairoRunner::new(&program, &config);
        runner.vm.record_instruction(
            i16::MAX.into(),
            i16::MAX.into(),
            i16::MAX.into(),
            &addresses,
        );
        assert_eq!(runner.get_perm_range_check_limits(), Some((65535, 65535)));
        runner
            .vm
            .record_instruction(i16::MIN.into(), 0, i16::MAX.into(), &addresses);
        assert_eq!(runner.get_perm_range_check_limits(), Some((0, 65535)));
    }

    #[test]
    fn range_limits_only_change_when_instruction_reaches_bookkeeping() {
        const COPY: u128 = 0x48127fff7fff8000;
        const CALL: u128 = 0x1104800180018000;
        let mut skipped = fixture(COPY, &[Some(1u32.into())], 1, 1, true);
        skipped.skip_instruction_execution = true;
        skipped.step_instruction().unwrap();
        assert!(skipped.rc_limits.is_none());
        let mut missing = fixture(COPY, &[None], 1, 1, true);
        assert!(missing.step_instruction().is_err());
        assert!(missing.rc_limits.is_none());
        assert!(missing.trace.as_ref().unwrap().is_empty());
        let mut failed_jump = fixture(CALL, &[], 0, 0, true);
        failed_jump.delete_unaccessed((0, 1).into()).unwrap();
        failed_jump
            .insert_value((0, 1).into(), Felt252::MAX)
            .unwrap();
        assert!(failed_jump.step_instruction().is_err());
        assert_eq!(failed_jump.rc_limits, Some((32768, 32769)));
        assert_eq!(failed_jump.trace.as_ref().unwrap().len(), 1);
        assert_eq!(failed_jump.current_step, 0);
    }
}
