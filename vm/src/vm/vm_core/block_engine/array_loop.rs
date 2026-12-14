//! Compile a recursive array fill into affine columns. Binding the columns once
//! proves the branch, argument transfer and address bounds for an entire batch.
use super::*;
use crate::math_utils::felt_from_u32;

const MAX_ARRAY_ROWS: usize = MAX_ROWS + 1;
const MAX_BATCH: usize = 256;
const REGISTER_COUNT: usize = MAX_INPUTS + MAX_OUTPUTS;
#[cfg(test)]
thread_local! {
    static BATCH_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct TraceRow {
    pc: usize,
    words: usize,
    ap: usize,
}

pub(super) struct ArrayLoop {
    rows: Vec<TraceRow>,
    limits: (isize, isize),
    inputs: Vec<Input>,
    columns: Vec<Action>,
    counter: u8,
    bound: u8,
    step: i64,
    store: (u8, i16, u8),
}

impl ArrayLoop {
    pub(super) fn entry(&self) -> usize {
        self.rows[0].pc
    }

    pub(super) fn discover(
        loops: &mut Vec<Self>,
        vm: &VirtualMachine,
        stop: Relocatable,
        hints: &RunHints<'_>,
        entry: usize,
        call: usize,
    ) -> bool {
        if let Some(plan) = Self::infer(vm, stop, hints, entry, call) {
            if loops.try_reserve(1).is_ok() {
                loops.push(plan);
                return true;
            }
        }
        false
    }

    fn infer(
        vm: &VirtualMachine,
        stop: Relocatable,
        hints: &RunHints<'_>,
        entry: usize,
        call: usize,
    ) -> Option<Self> {
        let cached = |pc| vm.instruction_cache.get(pc).copied().flatten();
        if !matches!(
            cached(entry)?.kind,
            ExecutionKind::AppendSub | ExecutionKind::Generic
        ) {
            return None;
        }
        let code = vm.segments.memory.data.first()?;
        // AP and FP coincide at a recursive entry. Reuse the block compiler's
        // register assignment and lookup of all operands, including dummy reads.
        let mut builder = Plan {
            frame_delta: Some(0),
            ..Default::default()
        };
        builder.inputs.try_reserve_exact(MAX_INPUTS).ok()?;
        let mut rows = Vec::new();
        let mut columns = Vec::new();
        rows.try_reserve_exact(MAX_ARRAY_ROWS).ok()?;
        columns.try_reserve_exact(MAX_ARRAY_ROWS).ok()?;
        let mut guard = None;
        let mut store = None;
        let mut limits = (isize::MAX, isize::MIN);
        let mut pc = entry;
        loop {
            if rows.len() == MAX_ARRAY_ROWS
                || stop == (0, pc).into()
                || hints.range_for((0, pc).into()).is_some()
            {
                return None;
            }
            let i = cached(pc)?;
            let end = pc.checked_add(i.size())?;
            if code.get(pc..end)?.iter().any(MemoryCell::is_none) {
                return None;
            }
            rows.push(TraceRow {
                pc,
                words: i.size(),
                ap: builder.outputs,
            });
            let (lo, hi) = i.offset_range();
            limits = (limits.0.min(lo), limits.1.max(hi));
            match i.kind {
                ExecutionKind::AppendCopy
                | ExecutionKind::AppendAdd
                | ExecutionKind::AppendSub
                | ExecutionKind::AppendMul => {
                    columns.push(builder.lower(i, pc, code)?);
                    builder.outputs += 1;
                }
                ExecutionKind::Jnz if guard.is_none() => {
                    let Action::Jnz {
                        condition,
                        target,
                        increment: false,
                    } = builder.lower(i, pc, code)?
                    else {
                        return None;
                    };
                    let Action::Sub(a, b) =
                        *columns.get(usize::from(condition.checked_sub(OUTPUT_BASE)?))?
                    else {
                        return None;
                    };
                    guard = Some((a, b));
                    pc = target;
                    continue;
                }
                ExecutionKind::AssertEqOp0 if store.is_none() => {
                    let pointer = builder.stack(i.op0_register, i.off1)?;
                    let value = builder.stack(i.dst_register, i.off0)?;
                    store = Some((pointer, i.off2, value));
                }
                ExecutionKind::Generic
                    if i.opcode_extension == OpcodeExtension::Stone
                        && i.opcode == Opcode::NOp
                        && i.pc_update == PcUpdate::Regular
                        && i.ap_update == ApUpdate::Add
                        && i.res == Res::Op1
                        && i.op1_addr == Op1Addr::Imm
                        && i.off2 == 1
                        && code[pc + 1].as_felt() == Some(Felt252::ZERO) =>
                {
                    builder.stack(i.dst_register, i.off0)?;
                    builder.stack(i.op0_register, i.off1)?;
                }
                ExecutionKind::Call
                    if pc == call
                        && matches!(builder.lower(i,pc,code)?, Action::Call(t) if t == entry) =>
                {
                    break
                }
                _ => return None,
            }
            pc = end;
        }

        // A taken guard must compare the changing argument with a carried bound.
        let width = columns.len() + 2;
        let source_column = |r: u8| {
            let Input::Stack(_, delta) = *builder.inputs.get(usize::from(r))? else {
                return None;
            };
            if delta >= -2 {
                return None;
            }
            columns.get(width.checked_add_signed(delta)?).copied()
        };
        let shift = |r: u8| {
            let (literal, sign) = match source_column(r)? {
                Action::Add(a, b) if a == r => (b, 1),
                Action::Add(a, b) if b == r => (a, 1),
                Action::Sub(a, b) if a == r => (b, -1),
                _ => return None,
            };
            let Input::Literal(pc) = *builder.inputs.get(usize::from(literal))? else {
                return None;
            };
            Some(sign * small_signed_felt(&code.get(pc)?.as_felt()?)?)
        };
        let (a, b) = guard?;
        let (counter, bound, step) = [(a, b), (b, a)].into_iter().find_map(|(c, b)| {
            let step = shift(c)?;
            (step != 0 && matches!(source_column(b), Some(Action::Copy(r)) if r == b))
                .then_some((c, b, step))
        })?;
        // Every other data argument read by the body must carry forward unchanged.
        for (reg, input) in builder.inputs.iter().enumerate() {
            if reg as u8 != counter
                && matches!(input,Input::Stack(_, d) if *d < -2)
                && !matches!(source_column(reg as u8),Some(Action::Copy(r)) if usize::from(r)==reg)
            {
                return None;
            }
        }
        Some(Self {
            rows,
            limits,
            inputs: builder.inputs,
            columns,
            counter,
            bound,
            step,
            store: store?,
        })
    }

    pub(super) fn run(
        &self,
        vm: &mut VirtualMachine,
        stack_builtin: bool,
        max_steps: usize,
    ) -> Option<()> {
        let ap = vm.run_context.ap;
        let width = self.columns.len() + 2;
        let nrows = self.rows.len();
        let mem = &vm.segments.memory;
        let stack = mem.data.get(1)?;
        if stack_builtin
            || vm.run_context.fp != ap
            || stack.len() != ap
            || mem.has_validation_rule(1)
        {
            return None;
        }
        let mut room = MAX_BATCH
            .min((stack.capacity() - ap) / width)
            .min((usize::MAX - vm.current_step).min(max_steps) / nrows);
        if let Some(trace) = &vm.trace {
            if self.rows.iter().any(|r| r.pc > u32::MAX as usize) {
                return None;
            }
            room = room
                .min((trace.capacity() - trace.len()) / nrows)
                .min((u32::MAX as usize).checked_sub(ap)? / width);
        }
        if room < 2 {
            return None;
        }
        let mut regs = [None; REGISTER_COUNT];
        for (reg, input) in self.inputs.iter().enumerate() {
            let cell = match *input {
                Input::Stack(_, d) => {
                    let value = stack.get(ap.checked_add_signed(d)?)?.local_value()?;
                    // Link cells are allowed only as dummy operands. Their values
                    // change after the first frame and cannot bind a data column.
                    if d >= -2 {
                        continue;
                    }
                    value
                }
                Input::Literal(pc) => mem.data.first()?.get(pc)?.local_value()?,
            };
            regs[reg] = Some(Column::constant(cell)?);
        }
        let counter = usize::from(self.counter);
        let start = regs[counter]?.small()?.integer()?;
        let distance = regs[usize::from(self.bound)]?
            .small()?
            .integer()?
            .checked_sub(start)?;
        if distance % self.step != 0 {
            return None;
        }
        let trips = usize::try_from(distance / self.step).ok()?.min(room);
        if trips < 2 {
            return None;
        }
        regs[counter] = Some(Column::Small(Series {
            stride: self.step,
            ..Series::int(start)
        }));
        for (j, action) in self.columns.iter().enumerate() {
            regs[MAX_INPUTS + j] = Some(Column::evaluate(*action, &regs, trips)?);
        }
        let (ptr, offset, src) = self.store;
        let addr = regs[usize::from(ptr)]?
            .small()?
            .plus(Series::int(i64::from(offset)))?;
        addr.check(trips)?;
        let segment = usize::try_from(addr.segment?).ok()?;
        if segment < 2
            || addr.stride == 0
            || mem.has_validation_rule(segment)
            || vm
                .builtin_runners
                .iter()
                .chain(&vm.simulated_builtin_runners)
                .any(|b| b.base() == segment)
        {
            return None;
        }
        let heap = mem.data.get(segment)?;
        let capacity = heap.capacity();
        let first = usize::try_from(addr.base).ok()?;
        if first >= capacity {
            return None;
        }
        let mut trips = trips;
        if addr.stride > 0 {
            trips = trips.min((capacity - 1 - first) / (addr.stride as usize) + 1);
        }
        if trips < 2 {
            return None;
        }
        let last = addr.number_at(trips - 1) as usize;
        let high = first.max(last);
        if first.min(last) < heap.len()
            && (0..trips).any(|n| {
                heap.get(addr.number_at(n) as usize)
                    .is_some_and(MemoryCell::is_some)
            })
        {
            return None;
        }
        // A store may copy an already computed witness column. Otherwise give
        // its source one extra slot outside the frame that is copied to the stack.
        let heap_column = src
            .checked_sub(OUTPUT_BASE)
            .map(usize::from)
            .unwrap_or(width);
        let mut frame = [MemoryCell::NONE; MAX_OUTPUTS + 1];
        let mut narrow = [(0, Series::int(0)); MAX_OUTPUTS + 1];
        let mut wide = [(0, FieldSeries::ZERO); MAX_OUTPUTS + 1];
        let (mut narrow_len, mut wide_len) = (0, 0);
        let columns = (0..width - 2)
            .map(|j| (j, MAX_INPUTS + j))
            .chain((heap_column == width).then_some((width, usize::from(src))));
        for (j, register) in columns {
            match regs[register]? {
                Column::Small(series) => {
                    frame[j] = series.cell(0);
                    if series.stride != 0 {
                        narrow[narrow_len] = (j, series);
                        narrow_len += 1;
                    }
                }
                Column::Field(series) => {
                    frame[j] = marked(MemoryCell::new(series.value.into()));
                    if series.stride != Felt252::ZERO {
                        wide[wide_len] = (j, series);
                        wide_len += 1;
                    }
                }
            }
        }
        let call = self.rows.last()?;
        frame[width - 1] = marked(MemoryCell::new((0, call.pc + call.words).into()));

        // All reads, deductions, branches, address arithmetic and allocation
        // bounds for these rows have now been checked. Commit without allocation.
        let (prefix, rest) = vm.segments.memory.data.split_at_mut(segment);
        let heap = &mut rest[0];
        let (code, stack_segments) = prefix.split_at_mut(1);
        let stack = &mut stack_segments[0];
        for input in &self.inputs {
            if let Input::Stack(_, d) = *input {
                stack[ap.wrapping_add_signed(d)].mark_accessed();
            }
        }
        for r in &self.rows {
            for word in &mut code[0][r.pc..r.pc + r.words] {
                word.mark_accessed();
            }
        }
        if high >= heap.len() {
            heap.resize(high + 1, MemoryCell::NONE);
        }
        for n in 0..trips {
            for &(j, series) in &narrow[..narrow_len] {
                frame[j] = series.cell(n);
            }
            frame[width - 2] = marked(MemoryCell::new((1, ap + n * width).into()));
            stack.extend_from_slice(&frame[..width]);
            heap[addr.number_at(n) as usize] = frame[heap_column];
            for (j, series) in &mut wide[..wide_len] {
                series.value += series.stride;
                frame[*j] = marked(MemoryCell::new(series.value.into()));
            }
        }
        if let Some(trace) = &mut vm.trace {
            trace.push_program_frames(
                self.rows
                    .iter()
                    .map(|r| (r.pc as u32, (ap + r.ap) as u32, ap as u32)),
                trips as u32,
                width as u32,
            );
        }
        vm.record_offset_range(self.limits);
        vm.current_step += trips * nrows;
        vm.run_context.ap += trips * width;
        vm.run_context.fp = vm.run_context.ap;
        #[cfg(test)]
        BATCH_ROWS.with(|total| total.set(total.get() + trips * nrows));
        Some(())
    }
}

fn marked(mut cell: MemoryCell) -> MemoryCell {
    cell.mark_accessed();
    cell
}

#[derive(Clone, Copy)]
struct Series {
    base: i64,
    stride: i64,
    segment: Option<isize>,
}

impl Series {
    const fn int(base: i64) -> Self {
        Self {
            base,
            stride: 0,
            segment: None,
        }
    }
    fn integer(self) -> Option<i64> {
        self.segment.is_none().then_some(self.base)
    }
    fn plus(self, other: Self) -> Option<Self> {
        if self.segment.is_some() && other.segment.is_some() {
            return None;
        }
        Some(Self {
            base: self.base.checked_add(other.base)?,
            stride: self.stride.checked_add(other.stride)?,
            segment: self.segment.or(other.segment),
        })
    }
    fn minus(self, other: Self) -> Option<Self> {
        Some(Self {
            base: self.integer()?.checked_sub(other.integer()?)?,
            stride: self.stride.checked_sub(other.stride)?,
            segment: None,
        })
    }
    fn times(self, other: Self) -> Option<Self> {
        if self.stride != 0 && other.stride != 0 {
            return None;
        }
        Some(Self {
            base: self.integer()?.checked_mul(other.integer()?)?,
            stride: self
                .stride
                .checked_mul(other.base)?
                .checked_add(self.base.checked_mul(other.stride)?)?,
            segment: None,
        })
    }
    fn check(self, trips: usize) -> Option<()> {
        let last = self
            .base
            .checked_add(self.stride.checked_mul(trips as i64 - 1)?)?;
        for n in [self.base, last] {
            if self.segment.is_some() {
                usize::try_from(n).ok()?;
            } else {
                u32::try_from(n.unsigned_abs()).ok()?;
            }
        }
        Some(())
    }
    fn number_at(self, n: usize) -> i64 {
        self.base + self.stride * (n as i64)
    }
    fn cell(self, n: usize) -> MemoryCell {
        let x = self.number_at(n);
        marked(MemoryCell::new(match self.segment {
            Some(s) => (s, x as usize).into(),
            None if x < 0 => (-felt_from_u32(x.unsigned_abs() as u32)).into(),
            None => felt_from_u32(x as u32).into(),
        }))
    }
}

/// Integer bounds are required for pointer arithmetic and the counted guard.
/// A field-valued column can wrap modulo Cairo's prime between iterations.
#[derive(Clone, Copy)]
enum Column {
    Small(Series),
    Field(FieldSeries),
}

#[derive(Clone, Copy)]
struct FieldSeries {
    value: Felt252,
    stride: Felt252,
}

impl FieldSeries {
    const ZERO: Self = Self {
        value: Felt252::ZERO,
        stride: Felt252::ZERO,
    };
}

impl Column {
    fn constant(cell: MemoryCell) -> Option<Self> {
        if let Some(r) = cell.as_relocatable() {
            return Some(Self::Small(Series {
                base: i64::try_from(r.offset).ok()?,
                stride: 0,
                segment: Some(r.segment_index),
            }));
        }
        let value = cell.as_felt()?;
        if let Some(n) = small_signed_felt(&value) {
            return Some(Self::Small(Series::int(n)));
        }
        // Public raw constructors can supply unreduced Montgomery residues.
        // Cairo's prime is 2^251 + 17*2^192 + 1 in these big-endian limbs.
        const MODULUS: [u64; 4] = [(1_u64 << 59) + 17, 0, 0, 1];
        (value.to_raw() < MODULUS).then_some(Self::Field(FieldSeries {
            value,
            stride: Felt252::ZERO,
        }))
    }

    fn small(self) -> Option<Series> {
        match self {
            Self::Small(s) => Some(s),
            Self::Field(_) => None,
        }
    }

    fn field(self) -> Option<FieldSeries> {
        match self {
            Self::Field(s) => Some(s),
            Self::Small(s) => Some(FieldSeries {
                value: Felt252::from(s.integer()?),
                stride: Felt252::from(s.stride),
            }),
        }
    }

    fn evaluate(
        action: Action,
        regs: &[Option<Self>; REGISTER_COUNT],
        trips: usize,
    ) -> Option<Self> {
        let reg = |r: u8| regs[usize::from(r)];
        let (a, b) = match action {
            Action::Copy(r) => return reg(r),
            Action::Add(a, b) | Action::Sub(a, b) | Action::Mul(a, b) => (reg(a)?, reg(b)?),
            _ => return None,
        };
        if let (Self::Small(x), Self::Small(y)) = (a, b) {
            let small = match action {
                Action::Add(_, _) => x.plus(y),
                Action::Sub(_, _) => x.minus(y),
                Action::Mul(_, _) => x.times(y),
                _ => unreachable!(),
            };
            if let Some(s) = small.filter(|s| s.check(trips).is_some()) {
                return Some(Self::Small(s));
            }
        }
        // Widen only field expressions. Out-of-range pointer arithmetic must
        // defer to the interpreter before producing any effects.
        let (x, y) = (a.field()?, b.field()?);
        let s = match action {
            Action::Add(_, _) => FieldSeries {
                value: x.value + y.value,
                stride: x.stride + y.stride,
            },
            Action::Sub(_, _) => FieldSeries {
                value: x.value - y.value,
                stride: x.stride - y.stride,
            },
            Action::Mul(_, _) if x.stride == Felt252::ZERO => FieldSeries {
                value: x.value * y.value,
                stride: x.value * y.stride,
            },
            Action::Mul(_, _) if y.stride == Felt252::ZERO => FieldSeries {
                value: x.value * y.value,
                stride: x.stride * y.value,
            },
            _ => return None,
        };
        Some(Self::Field(s))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::vm_core::assert_same_state;
    use crate::vm::vm_memory::memory::ValidationRule;
    use std::num::NonZeroUsize;

    const CALL: usize = 14;
    const EXIT: usize = 17;
    const BODY_ROWS: usize = 12;

    fn fill_vm(
        start: i32,
        bound: i32,
        increment: i32,
        base: impl Into<Felt252>,
        scale: impl Into<Felt252>,
        trace: bool,
    ) -> VirtualMachine {
        // Compiled array[iterator] = base + scale * iterator. Its return
        // address is a stop sentinel just after the caller's final ret.
        let code = [
            (0x48297ffc80007ffd, None),
            (0x20680017fff7fff, Some(3)),
            (0x208b7fff7fff7ffe, None),
            (0x482a7ffd7ff98000, None),
            (0x484a7ffd7ffb8000, None),
            (0x48327fff7ffa8000, None),
            (0x400080007ffd7fff, None),
            (0x480a7ff97fff8000, None),
            (0x480a7ffa7fff8000, None),
            (0x480a7ffb7fff8000, None),
            (0x480a7ffc7fff8000, None),
            (0x482680017ffd8000, Some(increment)),
            (0x1104800180018000, Some(-(CALL as i32))),
            (0x208b7fff7fff7ffe, None),
        ];
        let inputs = [
            (2, 0).into(),
            base.into().into(),
            scale.into().into(),
            Felt252::from(bound).into(),
            Felt252::from(start).into(),
            (1, 0).into(),
            (0, EXIT).into(),
        ];
        let mut v = super::super::tests::vm(&code, &inputs, trace);
        v.segments.memory.data[1].reserve(4096);
        v.segments.memory.data[2].reserve(1024);
        if trace {
            v.trace = Some(Vec::with_capacity(4096).into());
        }
        v
    }

    fn generic_step(v: &mut VirtualMachine) -> Result<(), VirtualMachineError> {
        let i = v.decode_current_instruction()?;
        v.run_instruction(&i)
    }

    #[test]
    fn affine_array_batch_reconstructs_stack_heap_and_trace() {
        let hints = RunHints::new(Vec::new(), &[]);
        for trace in [false, true] {
            for (start, bound, increment, base, scale) in
                [(0, 273, 1, 7, 3), (4, 24, 2, -5, 9), (31, 1, -3, 19, -7)]
            {
                let make = || fill_vm(start, bound, increment, base, scale, trace);
                let (mut fast, mut reference) = (make(), make());
                let p = ArrayLoop::infer(&fast, (0, EXIT).into(), &hints, 0, CALL).unwrap();
                p.run(&mut fast, false, usize::MAX).unwrap();
                let trips = usize::try_from((bound - start) / increment)
                    .unwrap()
                    .min(MAX_BATCH);
                assert_eq!(fast.current_step, trips * BODY_ROWS);
                for _ in 0..fast.current_step {
                    generic_step(&mut reference).unwrap();
                }
                assert_same_state(&fast, &reference);
                // The ordinary dispatch entry can resume across the recursive return chain.
                let mut engine = BlockEngine::default();
                engine.run(&mut fast, (0, EXIT).into(), &hints).unwrap();
                while reference.get_pc() != (0, EXIT).into() {
                    generic_step(&mut reference).unwrap();
                }
                assert_same_state(&fast, &reference);
            }
        }
    }

    #[test]
    fn affine_array_budget_matches_scalar_at_batch_boundaries() {
        let hints = RunHints::new(Vec::new(), &[]);
        for trace in [false, true] {
            for budget in [
                0,
                1,
                BODY_ROWS - 1,
                BODY_ROWS,
                BODY_ROWS + 1,
                2 * BODY_ROWS - 1,
                2 * BODY_ROWS,
                2 * BODY_ROWS + 1,
            ] {
                let make = || fill_vm(0, 40, 1, 7, 3, trace);
                let (mut fast, mut reference) = (make(), make());
                let stop = (0, EXIT).into();
                let mut remaining = budget;
                let result = BlockEngine::default()
                    .run_with_budget(&mut fast, stop, &hints, &mut remaining)
                    .unwrap();
                for _ in 0..budget {
                    generic_step(&mut reference).unwrap();
                }
                assert_eq!(fast.current_step, reference.current_step);
                assert_eq!(remaining, 0);
                assert_same_state(&fast, &reference);
                assert_eq!(result, budget != 0);
            }
        }
    }

    #[test]
    fn wide_coefficients_and_modular_wrap_match_cold_generic_execution() {
        let hints = RunHints::new(Vec::new(), &[]);
        let wide_scale = Felt252::from_hex_unchecked("0x37000000000000000000000000000000000000000");
        let big_base = Felt252::from_hex_unchecked(
            "0x2a000000000000000000000000000000000000000000000000000000002",
        );
        let last_raw = Felt252::from_raw([(1_u64 << 59) + 17, 0, 0, 0]);
        for (start, increment, trips, base, scale) in [
            (0, 1, 273, -wide_scale, wide_scale),
            (3, 2, 33, big_base, Felt252::from(23_589_912_357_u64)),
            (88, -2, 30, last_raw, -wide_scale),
            // Both inputs fit the signed narrow domain but the product and
            // sum columns leave it during the batch.
            (1, 1, 27, Felt252::ONE, Felt252::from(u32::MAX)),
        ] {
            let bound = start + increment * trips;
            let make = || fill_vm(start, bound, increment, base, scale, true);
            let (mut fast, mut reference) = (make(), make());
            fast.instruction_cache.clear();
            BATCH_ROWS.with(|c| c.set(0));
            let stop = (0, EXIT).into();
            BlockEngine::default().run(&mut fast, stop, &hints).unwrap();
            while reference.get_pc() != stop {
                generic_step(&mut reference).unwrap();
            }
            assert_same_state(&fast, &reference);
            assert!(BATCH_ROWS.with(|c| c.get()) > fast.current_step / 2);
            for n in 0..trips {
                let i = start + n * increment;
                let actual = fast.get_integer((2, i as usize).into()).unwrap();
                assert_eq!(*actual, base + scale * Felt252::from(i));
            }
        }
    }

    #[test]
    fn wide_fill_reordered_arguments_and_zero_ap_adjustment() {
        // The layout produced for poseidon_multirun.fill_array carries the
        // pointer last and starts with "ap += 0".
        const STOP: usize = 19;
        let code = [
            (0x40780017fff7fff, Some(0)),
            (0x48297ffb80007ffc, None),
            (0x20680017fff7fff, Some(3)),
            (0x208b7fff7fff7ffe, None),
            (0x482a7ffc7ffd8000, None),
            (0x484a7ffa7ffc8000, None),
            (0x48327fff7ff98000, None),
            (0x400080007ffd7fff, None),
            (0x480a7ff97fff8000, None),
            (0x480a7ffa7fff8000, None),
            (0x480a7ffb7fff8000, None),
            (0x482680017ffc8000, Some(1)),
            (0x480a7ffd7fff8000, None),
            (0x1104800180018000, Some(-16)),
            (0x208b7fff7fff7ffe, None),
        ];
        let args = [
            Felt252::from_hex_unchecked(
                "0x56789012345678901234567890123456789012345678901234567890123456",
            )
            .into(),
            Felt252::from(23_589_912_357_u64).into(),
            317u32.into(),
            0u32.into(),
            (2, 7).into(),
            (1, 0).into(),
            (0, STOP).into(),
        ];
        let make = || super::super::tests::vm(&code, &args, true);
        let (mut fast, mut reference) = (make(), make());
        fast.instruction_cache.clear();
        BATCH_ROWS.with(|c| c.set(0));
        BlockEngine::default()
            .run(&mut fast, (0, STOP).into(), &RunHints::new(Vec::new(), &[]))
            .unwrap();
        while reference.get_pc() != (0, STOP).into() {
            generic_step(&mut reference).unwrap();
        }
        assert_same_state(&fast, &reference);
        assert!(BATCH_ROWS.with(|c| c.get()) > fast.current_step / 2);
    }

    #[test]
    fn cold_dispatch_discovers_distinct_compiled_fill_loops() {
        let hints = RunHints::new(Vec::new(), &[]);
        for simple in [true, false] {
            for trace in [true, false] {
                let make = || {
                    if !simple {
                        return fill_vm(0, 40, 1, 123, -3, trace);
                    }
                    // This function writes the iterator itself and only carries
                    // three arguments. Place its header away from program offset 0.
                    let code = [
                        (0x10780017fff7fff, Some(2)),
                        (0x48297ffc80007ffd, None),
                        (0x20680017fff7fff, Some(3)),
                        (0x208b7fff7fff7ffe, None),
                        (0x482a7ffd7ffb8000, None),
                        (0x400180007fff7ffd, None),
                        (0x480a7ffb7fff8000, None),
                        (0x480a7ffc7fff8000, None),
                        (0x482680017ffd8000, Some(1)),
                        (0x1104800180018000, Some(-10)),
                        (0x208b7fff7fff7ffe, None),
                    ];
                    let inputs = [
                        (2, 0).into(),
                        40u32.into(),
                        0u32.into(),
                        (1, 0).into(),
                        (0, 15).into(),
                    ];
                    let mut v = super::super::tests::vm(&code, &inputs, trace);
                    v.segments.memory.data[1].reserve(1024);
                    v.segments.memory.data[2].reserve(64);
                    if trace {
                        v.trace = Some(Vec::with_capacity(1024).into());
                    }
                    v
                };
                let (mut fast, mut reference) = (make(), make());
                fast.instruction_cache.clear();
                let stop = (0, if simple { 15 } else { EXIT }).into();
                let mut engine = BlockEngine::default();
                BATCH_ROWS.with(|c| c.set(0));
                engine.run(&mut fast, stop, &hints).unwrap();
                while reference.get_pc() != stop {
                    generic_step(&mut reference).unwrap();
                }
                assert_same_state(&fast, &reference);
                let used = BATCH_ROWS.with(|c| c.get());
                assert!(
                    used > fast.current_step / 2,
                    "simple={simple} trace={trace}: {used}/{} rows",
                    fast.current_step
                );
            }
        }
    }

    #[test]
    fn affine_array_declines_before_conflicts_and_observable_boundaries() {
        let hints = RunHints::new(Vec::new(), &[]);
        for case in 0..10 {
            let make = || {
                let mut v = fill_vm(0, if case == 0 { 21 } else { 20 }, 2, 7, 3, true);
                match case {
                    1 => {
                        v.insert_value((2, 12).into(), 1234).unwrap();
                    }
                    2 => {
                        v.segments.memory.add_validation_rule(
                            2,
                            ValidationRule(Box::new(|_, addr| Ok(vec![addr]))),
                        );
                    }
                    3 => {
                        v.set_fp(3);
                    }
                    4 => {
                        v.segments.memory.data[1][0] = MemoryCell::new((-1, 0).into());
                    }
                    5 => {
                        v.segments.memory.data[1].shrink_to_fit();
                    }
                    6 => {
                        v.current_step = usize::MAX - 4;
                    }
                    7 => {
                        v.trace = Some(Vec::with_capacity(7).into());
                    }
                    8 => {
                        v.segments.memory.data[1][1] = MemoryCell::new(
                            Felt252::from_raw([0x0800_0000_0000_0012, 0, 0, 0]).into(),
                        );
                    }
                    _ => {}
                }
                v
            };
            let (mut fast, mut reference) = (make(), make());
            let p = ArrayLoop::infer(&fast, (0, EXIT).into(), &hints, 0, CALL).unwrap();
            assert!(
                p.run(&mut fast, case == 9, usize::MAX).is_none(),
                "case {case}"
            );
            assert_same_state(&fast, &reference);
            if case == 1 {
                let error = BlockEngine::default()
                    .run(&mut fast, (0, EXIT).into(), &hints)
                    .unwrap_err();
                let expected = loop {
                    if let Err(e) = generic_step(&mut reference) {
                        break e;
                    }
                };
                assert_eq!(format!("{error:?}"), format!("{expected:?}"));
                assert_same_state(&fast, &reference);
            }
        }
        let v = fill_vm(0, 20, 1, 7, 3, true);
        let mut ranges = [None; CALL + 1];
        for boundary in [0, 1, 4, 7, CALL] {
            ranges[boundary] = Some((0, NonZeroUsize::new(1).unwrap()));
            assert!(ArrayLoop::infer(
                &v,
                (0, EXIT).into(),
                &RunHints::new(Vec::new(), &ranges),
                0,
                CALL
            )
            .is_none());
            ranges[boundary] = None;
            assert!(ArrayLoop::infer(&v, (0, boundary).into(), &hints, 0, CALL).is_none());
        }
    }
}
