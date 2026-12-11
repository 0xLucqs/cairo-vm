use super::trace_entry::TraceEntry;
use std::{
    cell::{Cell, OnceCell},
    fmt,
    ops::Deref,
};

use super::trace_prefix::{ProgramRow, TracePrefix, TraceRows};

/// Recorded instructions followed by a logical run of identical proof-padding rows.
/// The slice API materializes the full trace once and keeps its allocation for later writes.
pub(crate) struct TraceStorage {
    prefix: Cell<TracePrefix>,
    expanded: OnceCell<Vec<TraceEntry>>,
    tail: Option<TraceEntry>,
    len: usize,
    capacity: usize,
}

impl From<Vec<TraceEntry>> for TraceStorage {
    fn from(rows: Vec<TraceEntry>) -> Self {
        Self::new(TracePrefix::Full(rows))
    }
}

impl TraceStorage {
    pub(crate) fn program() -> Self {
        Self::new(TracePrefix::Program(Default::default()))
    }

    fn new(prefix: TracePrefix) -> Self {
        Self {
            len: prefix.len(),
            capacity: prefix.capacity(),
            prefix: Cell::new(prefix),
            expanded: OnceCell::new(),
            tail: None,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    fn check_full_capacity(&self) {
        // This panic is recoverable. Keep the compact prefix and padding tail
        // installed until the full row layout has passed Vec's size check.
        assert!(
            std::alloc::Layout::array::<TraceEntry>(self.capacity).is_ok(),
            "capacity overflow"
        );
    }

    fn take_recording(&mut self) -> TracePrefix {
        if let Some(full) = self.expanded.take() {
            self.tail = None;
            return TracePrefix::Full(full);
        }
        if self.tail.is_some() {
            self.check_full_capacity();
        }
        let prefix = self.prefix.take();
        match self.tail.take() {
            None => prefix,
            Some(row) => {
                let mut full = prefix.into_full(self.capacity);
                full.resize(self.len, row);
                TracePrefix::Full(full)
            }
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, entry: TraceEntry) {
        if self.tail.is_some() || self.expanded.get().is_some() {
            self.resume(entry);
            return;
        }
        let prefix = self.prefix.get_mut();
        prefix.push(entry);
        self.len += 1;
        self.capacity = prefix.capacity();
    }

    /// Record a compiled block's (pc, ap, fp) rows in program segment zero.
    /// The executor reserves space for the whole block before committing it.
    #[inline]
    pub(crate) fn push_program_rows_in_capacity(
        &mut self,
        rows: impl ExactSizeIterator<Item = (u32, u32, u32)>,
    ) {
        debug_assert!(rows.len() <= self.capacity - self.len);
        let rows = rows.map(|(pc, ap, fp)| ProgramRow { pc, ap, fp });
        if self.tail.is_some() || self.expanded.get().is_some() {
            for row in rows {
                self.push(row.expand());
            }
            return;
        }
        let prefix = self.prefix.get_mut();
        match prefix {
            TracePrefix::Program(dest) => dest.extend(rows),
            TracePrefix::Full(dest) => dest.extend(rows.map(|row| row.expand())),
        }
        self.len = prefix.len();
    }

    /// All coordinates, including the final frame, were bounded to u32 by the executor.
    /// Full/raw traces and small batches use the ordinary recording path.
    pub(crate) fn push_program_frames(
        &mut self,
        first: impl ExactSizeIterator<Item = (u32, u32, u32)> + Clone,
        iterations: u32,
        stride: u32,
    ) {
        debug_assert!(iterations > 0 && first.len() > 0);
        debug_assert!(first.len() * iterations as usize <= self.capacity - self.len);
        if iterations >= 8 && self.tail.is_none() && self.expanded.get().is_none() {
            if let TracePrefix::Program(dest) = self.prefix.get_mut() {
                let rows = first.clone().map(|(pc, ap, fp)| ProgramRow { pc, ap, fp });
                if dest.try_record_frames(rows, iterations, stride) {
                    self.len = self.prefix.get_mut().len();
                    self.capacity = self.prefix.get_mut().capacity();
                    return;
                }
            }
        }
        for i in 0..iterations {
            let advance = i * stride;
            self.push_program_rows_in_capacity(
                first
                    .clone()
                    .map(|(pc, ap, fp)| (pc, ap + advance, fp + advance)),
            );
        }
    }

    #[inline(never)]
    fn resume(&mut self, entry: TraceEntry) {
        if self.expanded.get().is_none() && self.tail.as_ref() == Some(&entry) {
            if self.len == self.capacity {
                let prefix = self.prefix.get_mut();
                // A compact trace can keep the padded suffix as a count. Reserve
                // physical space only if a caller materializes the complete trace.
                const MAX_PROGRAM_ROWS: usize = isize::MAX as usize / size_of::<ProgramRow>();
                if matches!(prefix, TracePrefix::Program(_)) {
                    // ProgramRow is larger than one byte. Vec doubles a nonempty
                    // allocation and requires at least four slots on first growth.
                    let next = self.len.saturating_mul(2).max(4);
                    if next > MAX_PROGRAM_ROWS {
                        prefix.reserve(next - prefix.len());
                    }
                    self.capacity = next;
                } else {
                    prefix.reserve(self.len - prefix.len() + 1);
                    self.capacity = prefix.capacity();
                }
            }
            self.len += 1;
        } else {
            let mut prefix = self.take_recording();
            prefix.push(entry);
            self.len += 1;
            self.capacity = prefix.capacity();
            self.prefix.set(prefix);
        }
    }

    pub(crate) fn extend_repeated_in_capacity(&mut self, row: TraceEntry, count: usize) {
        debug_assert!(count <= self.capacity - self.len);
        if count == 0 {
            return;
        }
        if self.expanded.get().is_some() || self.tail.as_ref().is_some_and(|prior| *prior != row) {
            let prefix = self.take_recording();
            self.prefix.set(prefix);
        }
        self.tail = Some(row);
        self.len += count;
    }

    pub(crate) fn parts(&mut self) -> (TraceRows<'_>, Option<(&TraceEntry, usize)>) {
        if let Some(full) = self.expanded.get() {
            return (TraceRows::Full(full), None);
        }
        let prefix = self.prefix.get_mut();
        (
            prefix.rows(),
            self.tail.as_ref().map(|row| (row, self.len - prefix.len())),
        )
    }

    pub(crate) fn into_parts(self) -> (TracePrefix, Option<(TraceEntry, usize)>) {
        if let Some(full) = self.expanded.into_inner() {
            return (TracePrefix::Full(full), None);
        }
        let prefix = self.prefix.into_inner();
        let repeated = self.tail.map(|row| (row, self.len - prefix.len()));
        (prefix, repeated)
    }

    #[cfg(test)]
    pub(crate) fn is_deferred(&self) -> bool {
        self.tail.is_some() && self.expanded.get().is_none()
    }
}

impl Deref for TraceStorage {
    type Target = [TraceEntry];

    fn deref(&self) -> &[TraceEntry] {
        self.expanded.get_or_init(|| {
            self.check_full_capacity();
            let mut rows = self.prefix.take().into_full(self.capacity);
            if let Some(row) = &self.tail {
                rows.resize(self.len, row.clone());
            }
            rows
        })
    }
}

impl fmt::Debug for TraceStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.deref().fmt(f)
    }
}

impl PartialEq for TraceStorage {
    fn eq(&self, other: &Self) -> bool {
        self.deref() == other.deref()
    }
}

#[cfg(test)]
impl Clone for TraceStorage {
    fn clone(&self) -> Self {
        self.deref().to_vec().into()
    }
}

#[cfg(test)]
impl PartialEq<Vec<TraceEntry>> for TraceStorage {
    fn eq(&self, other: &Vec<TraceEntry>) -> bool {
        self.deref() == other.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn row(pc: usize) -> TraceEntry {
        TraceEntry {
            pc: (0, pc).into(),
            ap: 3,
            fp: 7,
        }
    }

    #[test]
    fn interleaved_affine_frames_preserve_forward_reverse_and_raw_trace() {
        let template = [(9, 20, 17), (12, 21, 17), (4, 24, 17)];
        let mut trace = TraceStorage::new(TracePrefix::Program(Vec::with_capacity(1000).into()));
        let mut expected = Vec::new();
        for (iterations, stride) in [(15, 5), (1, 0), (8, 0), (32, 11)] {
            trace.push(row(75));
            expected.push(row(75));
            trace.push_program_frames(template.into_iter(), iterations, stride);
            for i in 0..iterations {
                expected.extend(template.map(|(pc, ap, fp)| TraceEntry {
                    pc: (0, pc as usize).into(),
                    ap: (ap + i * stride) as usize,
                    fp: (fp + i * stride) as usize,
                }));
            }
        }
        let TracePrefix::Program(recorded) = trace.prefix.get_mut() else {
            unreachable!()
        };
        assert!(recorded.plain_rows().is_none());
        assert_eq!(trace.parts().0.iter().collect::<Vec<_>>(), expected);
        assert!(trace
            .parts()
            .0
            .iter()
            .rev()
            .eq(expected.iter().rev().cloned()));
        trace.extend_repeated_in_capacity(row(99), 5);
        expected.extend(vec![row(99); 5]);
        let wide = TraceEntry {
            pc: (2, 0).into(),
            ap: 13,
            fp: 20,
        };
        trace.push(wide.clone());
        expected.push(wide);
        assert_eq!(&*trace, &expected);
    }

    #[test]
    fn compact_padding_crosses_growth_boundaries_without_reallocating_the_prefix() {
        for materialize_first in [false, true] {
            let mut trace = TraceStorage::new(TracePrefix::Program(Vec::with_capacity(4).into()));
            trace.push(row(1));
            trace.extend_repeated_in_capacity(row(9), 3);
            let original_capacity = trace.prefix.get_mut().capacity();
            for _ in 4..70 {
                trace.push(row(9));
            }
            assert_eq!(trace.prefix.get_mut().capacity(), original_capacity);
            assert_eq!(trace.capacity(), 128);
            let (rows, tail) = trace.parts();
            assert_eq!(rows.iter().count(), 1);
            assert_eq!(tail, Some((&row(9), 69)));
            if materialize_first {
                assert_eq!(trace[69], row(9));
            }
            trace.push(row(10));
            assert_eq!(trace.capacity(), 128);
            assert_eq!(trace.len(), 71);
            assert_eq!(trace[0], row(1));
            assert!(trace[1..70].iter().all(|entry| *entry == row(9)));
            assert_eq!(trace[70], row(10));
        }
    }

    #[test]
    fn compact_tail_reports_vec_capacity_overflow_before_advancing() {
        let mut trace = TraceStorage::new(TracePrefix::Program(Vec::with_capacity(4).into()));
        trace.push(row(1));
        trace.extend_repeated_in_capacity(row(9), 3);
        // Model the last representable power-of-two capacity without allocating
        // a host-sized array. The next doubled Vec layout would overflow.
        let maximum = isize::MAX as usize / size_of::<ProgramRow>();
        let len = (maximum / 2 + 1).next_power_of_two();
        trace.len = len;
        trace.capacity = len;
        let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| trace.push(row(9))));
        assert!(error.is_err());
        assert_eq!(trace.len(), len);
        assert_eq!(trace.capacity(), len);
    }

    #[test]
    fn full_view_overflow_keeps_compact_prefix_and_logical_tail() {
        for resume in [false, true] {
            let mut trace = TraceStorage::new(TracePrefix::Program(Vec::with_capacity(4).into()));
            trace.push(row(1));
            trace.extend_repeated_in_capacity(row(9), 3);
            // Compact rows still fit in a Vec layout, but full rows do not.
            let capacity = isize::MAX as usize / size_of::<TraceEntry>() + 1;
            trace.len = capacity;
            trace.capacity = capacity;
            let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if resume {
                    trace.push(row(10));
                } else {
                    let _ = &trace[..];
                }
            }));
            assert!(error.is_err());
            assert_eq!(trace.len(), capacity);
            let (rows, tail) = trace.parts();
            assert_eq!(rows.iter().collect::<Vec<_>>(), vec![row(1)]);
            assert_eq!(tail, Some((&row(9), capacity - 1)));
        }
    }

    #[test]
    fn block_append_matches_individual_rows_across_storage_states() {
        let last = (7, 3, 7);
        for compact in [false, true] {
            for padded in [false, true] {
                for expanded in [false, true] {
                    for block in [
                        &[][..],
                        &[last],
                        &[last, (5, u32::MAX, 2), (u32::MAX, 7, u32::MAX)],
                    ] {
                        let make_trace = || {
                            let prefix = if compact {
                                TracePrefix::Program(Vec::with_capacity(16).into())
                            } else {
                                TracePrefix::Full(Vec::with_capacity(16))
                            };
                            let mut trace = TraceStorage::new(prefix);
                            trace.push(row(2));
                            if padded {
                                trace.extend_repeated_in_capacity(row(7), 2);
                            }
                            if expanded {
                                assert_eq!(trace.last().unwrap().ap, 3);
                            }
                            trace
                        };
                        let (mut batch, mut scalar) = (make_trace(), make_trace());
                        batch.push_program_rows_in_capacity(block.iter().copied());
                        for &(pc, ap, fp) in block {
                            scalar.push(TraceEntry {
                                pc: (0, pc as usize).into(),
                                ap: ap as usize,
                                fp: fp as usize,
                            });
                        }
                        assert_eq!(batch.capacity(), scalar.capacity());
                        assert_eq!(batch.len(), scalar.len());
                        assert_eq!(batch.is_deferred(), scalar.is_deferred());
                        assert_eq!(&*batch, &*scalar);
                    }
                }
            }
        }
    }

    #[test]
    fn compact_recording_preserves_wide_registers_padding_and_continuation() {
        let mut wide_rows = vec![TraceEntry {
            pc: (-1, 0).into(),
            ap: 3,
            fp: 4,
        }];
        if let Some(wide) = (u32::MAX as usize).checked_add(1) {
            wide_rows.extend([
                TraceEntry {
                    pc: (0, wide).into(),
                    ap: 1,
                    fp: 2,
                },
                TraceEntry {
                    pc: (0, 3).into(),
                    ap: wide,
                    fp: 2,
                },
                TraceEntry {
                    pc: (0, 3).into(),
                    ap: 1,
                    fp: wide,
                },
            ]);
        }
        for wide in wide_rows {
            for raw_read in [false, true] {
                let mut trace = TraceStorage::program();
                trace.push(row(9));
                trace.push(row(10));
                trace.extend_repeated_in_capacity(row(11), 2);
                let mut expected = vec![row(9), row(10), row(11), row(11)];
                if raw_read {
                    assert_eq!(&*trace, &expected);
                }
                trace.push(wide.clone());
                expected.push(wide.clone());
                assert_eq!(&*trace, &expected);
                trace.push(row(12));
                expected.push(row(12));
                assert_eq!(&*trace, &expected);
            }
            let mut trace = TraceStorage::program();
            trace.push(row(1));
            trace.push(wide.clone());
            assert_eq!(
                trace.parts().0.iter().collect::<Vec<_>>(),
                vec![row(1), wide]
            );
        }
    }

    #[test]
    fn deferred_rows_preserve_builder_pointer_and_capacity() {
        let mut prefix = Vec::with_capacity(128);
        prefix.push(row(1));
        let pointer = prefix.as_ptr();
        let capacity = prefix.capacity();
        let mut trace = TraceStorage::from(prefix);
        trace.extend_repeated_in_capacity(row(9), 63);
        assert!(trace.is_deferred());
        assert_eq!(trace.len(), 64);
        assert_eq!(trace.capacity(), capacity);
        let (prefix, repeated) = trace.parts();
        assert_eq!(prefix.iter().collect::<Vec<_>>(), vec![row(1)]);
        assert_eq!(repeated, Some((&row(9), 63)));
        assert!(trace.is_deferred());
        assert_eq!(trace.as_ptr(), pointer);
        assert!(!trace.is_deferred());
        assert_eq!(trace.as_ptr(), pointer);
        assert_eq!(trace.capacity(), capacity);
        trace.push(row(10));
        assert_eq!(trace.as_ptr(), pointer);
        assert_eq!(trace.len(), 65);
        assert_eq!(trace[0], row(1));
        assert!(trace[1..64].iter().all(|entry| *entry == row(9)));
        assert_eq!(trace[64], row(10));
    }

    #[test]
    fn repeated_rounds_and_ordinary_push_match_dense_growth() {
        for initial_capacity in [0, 3, 17, 128] {
            let mut dense = Vec::with_capacity(initial_capacity);
            dense.push(row(0));
            let mut trace = TraceStorage::from({
                let mut prefix = Vec::with_capacity(initial_capacity);
                prefix.push(row(0));
                prefix
            });
            for target in [2, 4, 8, 16, 64, 256, 1025] {
                // The first ordinary step of each run_for_steps must keep the tail deferred.
                trace.push(row(0));
                dense.push(row(0));
                while trace.len() < target {
                    let count = (target - trace.len()).min(trace.capacity() - trace.len());
                    trace.extend_repeated_in_capacity(row(0), count);
                    dense.resize(dense.len() + count, row(0));
                    assert_eq!(trace.len(), dense.len());
                    assert_eq!(trace.capacity(), dense.capacity());
                    if trace.len() < target {
                        trace.push(row(0));
                        dense.push(row(0));
                    }
                }
                assert_eq!(trace.len(), dense.len());
                assert_eq!(trace.capacity(), dense.capacity());
            }
            assert!(trace.is_deferred());
            trace.push(row(1));
            dense.push(row(1));
            assert_eq!(trace, dense);
        }
    }

    proptest! {
        #[test]
        fn mixed_recording_and_deferred_tails_match_dense_storage(
            operations in prop::collection::vec((0u8..4, any::<usize>(), 0usize..12), 0..100),
            capacity in 0usize..32,
        ) {
            let mut dense = Vec::with_capacity(capacity);
            let mut trace = TraceStorage::from(Vec::with_capacity(capacity));
            for (kind, pc, count) in operations {
                let entry = row(pc);
                match kind {
                    0 => { trace.push(entry.clone()); dense.push(entry); }
                    1 | 2 => {
                        let count = count.min(trace.capacity() - trace.len());
                        trace.extend_repeated_in_capacity(entry.clone(), count);
                        dense.resize(dense.len() + count, entry);
                    }
                    _ => { prop_assert_eq!(&*trace, dense.as_slice()); }
                }
                prop_assert_eq!(trace.len(), dense.len());
                prop_assert_eq!(trace.capacity(), dense.capacity());
                let (prefix, repeated) = trace.parts();
                let mut actual = prefix.iter().collect::<Vec<_>>();
                if let Some((row, count)) = repeated {
                    actual.resize(actual.len() + count, row.clone());
                }
                prop_assert_eq!(actual, dense.clone());
            }
            prop_assert_eq!(&*trace, dense.as_slice());
        }
    }
}
