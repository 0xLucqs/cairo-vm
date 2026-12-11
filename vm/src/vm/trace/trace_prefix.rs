use super::trace_entry::{RelocatedTraceEntry, TraceEntry};

/// Most Cairo programs execute segment zero with all three offsets below 2^32.
/// A trace switches to the full representation on its first wider row.
#[derive(Clone, Copy, Default)]
pub(crate) struct ProgramRow {
    pub(super) pc: u32,
    pub(super) ap: u32,
    pub(super) fp: u32,
}

impl ProgramRow {
    pub(crate) fn relocate(
        self,
        program_base: usize,
        execution_base: usize,
    ) -> RelocatedTraceEntry {
        RelocatedTraceEntry {
            pc: program_base + self.pc as usize,
            ap: execution_base + self.ap as usize,
            fp: execution_base + self.fp as usize,
        }
    }

    pub(crate) fn expand(&self) -> TraceEntry {
        TraceEntry {
            pc: (0, self.pc as usize).into(),
            ap: self.ap as usize,
            fp: self.fp as usize,
        }
    }
}

/// A run stores the first frame in `rows`. Later frames have the same PCs and
/// advance both execution registers by `stride` after each iteration.
struct FrameRun {
    first: usize,
    width: usize,
    iterations: u32,
    stride: u32,
}

#[derive(Default)]
pub(crate) struct ProgramTrace {
    rows: Vec<ProgramRow>,
    frames: Vec<FrameRun>,
    omitted: usize,
}

impl From<Vec<ProgramRow>> for ProgramTrace {
    fn from(rows: Vec<ProgramRow>) -> Self {
        Self {
            rows,
            ..Self::default()
        }
    }
}

impl ProgramTrace {
    fn len(&self) -> usize {
        self.rows.len() + self.omitted
    }

    pub(super) fn capacity(&self) -> usize {
        self.rows.capacity() + self.omitted
    }

    pub(crate) fn plain_rows(&self) -> Option<&[ProgramRow]> {
        self.frames.is_empty().then_some(&self.rows)
    }

    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = ProgramRow> + '_ {
        let sections = self.frames.iter().enumerate().flat_map(move |(i, frame)| {
            let from = i.checked_sub(1).map_or(0, |j| {
                let prior = &self.frames[j];
                prior.first + prior.width
            });
            let template = &self.rows[frame.first..frame.first + frame.width];
            self.rows[from..frame.first]
                .iter()
                .copied()
                .chain((0..frame.iterations).flat_map(move |i| {
                    let advance = i * frame.stride;
                    template.iter().map(move |row| ProgramRow {
                        pc: row.pc,
                        ap: row.ap + advance,
                        fp: row.fp + advance,
                    })
                }))
        });
        let last = self.frames.last().map_or(0, |f| f.first + f.width);
        sections.chain(self.rows[last..].iter().copied())
    }

    pub(super) fn extend(&mut self, rows: impl Iterator<Item = ProgramRow>) {
        self.rows.extend(rows);
    }

    pub(super) fn try_record_frames(
        &mut self,
        first_frame: impl ExactSizeIterator<Item = ProgramRow>,
        iterations: u32,
        stride: u32,
    ) -> bool {
        let width = first_frame.len();
        if self.frames.try_reserve(1).is_err() {
            return false;
        }
        let first = self.rows.len();
        self.rows.extend(first_frame);
        self.frames.push(FrameRun {
            first,
            width,
            iterations,
            stride,
        });
        self.omitted += width * (iterations as usize - 1);
        true
    }
}

pub(crate) enum TracePrefix {
    Full(Vec<TraceEntry>),
    Program(ProgramTrace),
}

impl Default for TracePrefix {
    fn default() -> Self {
        Self::Full(Vec::new())
    }
}

impl TracePrefix {
    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = TraceEntry> + '_ {
        let (full, program) = match self {
            Self::Full(rows) => (rows.as_slice(), None),
            Self::Program(rows) => ([].as_slice(), Some(rows)),
        };
        full.iter().cloned().chain(
            program
                .into_iter()
                .flat_map(|rows| rows.iter().map(|r| r.expand())),
        )
    }

    pub(crate) fn into_full(self, minimum_capacity: usize) -> Vec<TraceEntry> {
        match self {
            Self::Full(rows) => rows,
            Self::Program(rows) => {
                let mut full = Vec::with_capacity(rows.capacity().max(minimum_capacity));
                full.extend(rows.iter().map(|row| row.expand()));
                full
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Full(rows) => rows.len(),
            Self::Program(rows) => rows.len(),
        }
    }

    pub(super) fn capacity(&self) -> usize {
        match self {
            Self::Full(rows) => rows.capacity(),
            Self::Program(rows) => rows.capacity(),
        }
    }

    pub(super) fn reserve(&mut self, additional: usize) {
        match self {
            Self::Full(rows) => rows.reserve(additional),
            Self::Program(rows) => rows.rows.reserve(additional),
        }
    }

    pub(super) fn push(&mut self, entry: TraceEntry) {
        match self {
            Self::Full(rows) => rows.push(entry),
            Self::Program(rows) => {
                if entry.pc.segment_index == 0
                    && (entry.pc.offset | entry.ap | entry.fp) <= u32::MAX as usize
                {
                    rows.rows.push(ProgramRow {
                        pc: entry.pc.offset as u32,
                        ap: entry.ap as u32,
                        fp: entry.fp as u32,
                    });
                } else {
                    let mut full = std::mem::take(self).into_full(0);
                    full.push(entry);
                    *self = Self::Full(full);
                }
            }
        }
    }
}
