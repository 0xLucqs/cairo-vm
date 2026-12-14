//! Symbolic transfer across a counted sequence of identical call frames.
use super::*;
use crate::math_utils::felt_from_u32;

const MAX_FRAMES_PER_BATCH: usize = 256;
#[cfg(test)]
thread_local! {
    pub(super) static BULK_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Arg(isize),
    Imm(usize),
    Shift(isize, Shift),
    Sum(isize, isize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Shift {
    literal: usize,
    subtract: bool,
}

impl Shift {
    fn read(self, code: &[MemoryCell]) -> Option<i64> {
        let n = small_signed_felt(&code.get(self.literal)?.as_felt()?)?;
        Some(if self.subtract { -n } else { n })
    }
}

// The two carried arguments and their sum can occupy any output columns. The
// transfer for the next pair selects from exactly these three field values.
struct Carry {
    args: [isize; 2],
    next: [usize; 2],
    columns: Vec<(usize, usize)>,
}

fn carry_index([a, b]: [isize; 2], value: Value) -> Option<usize> {
    match value {
        Value::Arg(x) if x == a => Some(0),
        Value::Arg(x) if x == b => Some(1),
        Value::Sum(x, y) if (x == a && y == b) || (x == b && y == a) => Some(2),
        _ => None,
    }
}

pub(super) struct FrameTransfer {
    rows: usize,
    inputs: usize,
    width: usize,
    counter: isize,
    step: Shift,
    guard: Option<Shift>,
    counts: Vec<(usize, Option<Shift>)>,
    carry: Option<Carry>,
}

impl FrameTransfer {
    pub(super) fn infer(plan: &Plan) -> Option<Self> {
        let (call, body) = plan.rows.split_last()?;
        if !matches!(call.action, Action::Call(target) if target == plan.start.offset) {
            return None;
        }
        let width = plan.outputs;
        let slot = |delta: isize| width.checked_add_signed(delta).filter(|&i| i < width);
        let mut values = [None; MAX_INPUTS + MAX_OUTPUTS];
        for (i, input) in plan.inputs.iter().enumerate() {
            values[i] = Some(match *input {
                Input::Stack(_, delta) => {
                    slot(delta)?;
                    Value::Arg(delta)
                }
                Input::Literal(pc) => Value::Imm(pc),
            });
        }
        let mut guard = None;
        for row in body {
            let reg = |r: u8| values[usize::from(r)];
            let expr = match row.action {
                Action::Add(a, b) | Action::Sub(a, b) => {
                    let subtract = matches!(row.action, Action::Sub(_, _));
                    match (reg(a)?, reg(b)?) {
                        (Value::Arg(x), Value::Imm(literal)) => {
                            Value::Shift(x, Shift { literal, subtract })
                        }
                        (Value::Imm(literal), Value::Arg(x)) if !subtract => {
                            Value::Shift(x, Shift { literal, subtract })
                        }
                        (Value::Arg(x), Value::Arg(y)) if !subtract => Value::Sum(x, y),
                        _ => return None,
                    }
                }
                Action::Copy(a) => reg(a)?,
                Action::Jnz {
                    condition,
                    target,
                    increment: false,
                } if guard.is_none() && target != row.pc + 2 => {
                    guard = Some(match reg(condition)? {
                        Value::Arg(x) => (x, None),
                        Value::Shift(x, shift) => (x, Some(shift)),
                        _ => return None,
                    });
                    continue;
                }
                _ => return None,
            };
            values[MAX_INPUTS + usize::from(row.ap_delta)] = Some(expr);
        }
        let (counter, guard) = guard?;
        let exprs = &values[MAX_INPUTS..MAX_INPUTS + width];
        let Value::Shift(old, step) = exprs[slot(counter)?]? else {
            return None;
        };
        if old != counter {
            return None;
        }
        let mut carry = None;
        let mut counts = Vec::new();
        counts.try_reserve_exact(width).ok()?;
        for (i, expr) in exprs[..width - 2].iter().copied().enumerate() {
            match expr? {
                Value::Arg(x) if x == counter => counts.push((i, None)),
                Value::Shift(x, s) if x == counter => counts.push((i, Some(s))),
                _ => {}
            }
        }
        if counts.len() != width - 2 {
            let args = exprs.iter().flatten().find_map(|x| match *x {
                Value::Sum(a, b) if a != counter && b != counter => Some([a, b]),
                _ => None,
            })?;
            let next = [
                carry_index(args, exprs[slot(args[0])?]?)?,
                carry_index(args, exprs[slot(args[1])?]?)?,
            ];
            let mut columns = Vec::new();
            columns.try_reserve_exact(width - 2 - counts.len()).ok()?;
            for (i, expr) in exprs[..width - 2].iter().copied().enumerate() {
                if !counts.iter().any(|&(col, _)| col == i) {
                    columns.push((i, carry_index(args, expr?)?));
                }
            }
            carry = Some(Carry {
                args,
                next,
                columns,
            });
        }
        Some(Self {
            rows: plan.rows.len(),
            inputs: plan.inputs.len(),
            width,
            counter,
            step,
            guard,
            counts,
            carry,
        })
    }

    pub(super) fn run(
        &self,
        vm: &mut VirtualMachine,
        plan: &Plan,
        stack_builtin: bool,
        max_steps: usize,
    ) -> Option<()> {
        let ap = vm.run_context.ap;
        if stack_builtin || vm.run_context.fp != ap {
            return None;
        }
        let (code, stack) = vm.segments.memory.program_and_unvalidated_stack()?;
        if stack.len() != ap {
            return None;
        }
        let mut room = ((stack.capacity() - ap) / self.width)
            .min((usize::MAX - vm.current_step).min(max_steps) / self.rows)
            .min(MAX_FRAMES_PER_BATCH);
        if let Some(trace) = &vm.trace {
            if (plan.max_pc | ap) > u32::MAX as usize {
                return None;
            }
            room = room
                .min((trace.capacity() - trace.len()) / self.rows)
                .min((u32::MAX as usize - ap) / self.width);
        }
        if room < 2 {
            return None;
        }
        let mut accesses = [0; MAX_INPUTS];
        let mut naccess = 0;
        for input in &plan.inputs[..self.inputs] {
            match *input {
                Input::Stack(_, delta) => {
                    let index = ap.checked_add_signed(delta)?;
                    let cell = stack.get(index)?.local_value()?;
                    if !cell.is_accessed() {
                        accesses[naccess] = index;
                        naccess += 1;
                    }
                }
                Input::Literal(pc) => {
                    code.get(pc)?.local_value()?;
                }
            }
        }
        let argument = |d: isize| arithmetic_felt(*stack.get(ap.checked_add_signed(d)?)?);
        let offset = |shift: Option<Shift>| shift.map_or(Some(0), |s| s.read(code));
        let start = small_signed_felt(&argument(self.counter)?)?;
        let step = self.step.read(code)?;
        let guard = start + offset(self.guard)?;
        // Prove the first zero in ordinary integers without allowing field wrap.
        // Steps and inputs fit the signed difference of u32s by small_signed_felt.
        if step >= 0 || guard <= 0 || guard % (-step) != 0 {
            return None;
        }
        let trips = usize::try_from(guard / (-step)).ok()?.min(room);
        if trips < 2 {
            return None;
        }
        let last = start + (trips as i64 - 1) * step;
        let mut increments = [0; MAX_OUTPUTS];
        for (j, (_, which)) in self.counts.iter().enumerate() {
            let x = offset(*which)?;
            u32::try_from(start + x).ok()?;
            u32::try_from(last + x).ok()?;
            increments[j] = x;
        }
        let initial = match &self.carry {
            Some(c) => Some([argument(c.args[0])?, argument(c.args[1])?]),
            None => None,
        };
        // At this point every input, access, capacity and branch in the prefix is proven.
        let next = ap + trips * self.width;
        for &idx in &accesses[..naccess] {
            stack[idx].mark_accessed();
        }
        let marked = |mut c: MemoryCell| {
            c.mark_accessed();
            c
        };
        let mut frame = [MemoryCell::NONE; MAX_OUTPUTS];
        frame[self.width - 1] =
            marked(MemoryCell::new((0, plan.rows[self.rows - 1].pc + 2).into()));
        let mut carried = initial;
        let mut count = start;
        let mut base = ap;
        for _ in 0..trips {
            for ((col, _), offset) in self.counts.iter().zip(&increments) {
                let v = marked(MemoryCell::new(
                    felt_from_u32((count + offset) as u32).into(),
                ));
                frame[*col] = v;
            }
            if let (Some(carry), Some([a, b])) = (&self.carry, carried) {
                let vals = [a, b, a + b];
                for &(col, j) in &carry.columns {
                    frame[col] = marked(MemoryCell::new(vals[j].into()));
                }
                carried = Some([vals[carry.next[0]], vals[carry.next[1]]]);
            }
            frame[self.width - 2] = marked(MemoryCell::new((1, base).into()));
            stack.extend_from_slice(&frame[..self.width]);
            count += step;
            base += self.width;
        }
        let rows = &plan.rows[..self.rows];
        if !plan.code_recorded {
            for row in rows {
                for word in &mut code[row.pc..row.pc + usize::from(row.words)] {
                    word.mark_accessed();
                }
            }
            vm.record_offset_range(plan.limits);
        }
        if let Some(trace) = &mut vm.trace {
            trace.push_program_frames(
                rows.iter().map(|row| {
                    (
                        row.pc as u32,
                        (ap + usize::from(row.ap_delta)) as u32,
                        ap as u32,
                    )
                }),
                trips as u32,
                self.width as u32,
            );
        }
        vm.run_context.ap = next;
        vm.run_context.fp = next;
        #[cfg(test)]
        BULK_ROWS.with(|c| c.set(c.get() + trips * self.rows));
        vm.current_step += trips * self.rows;
        Some(())
    }
}
