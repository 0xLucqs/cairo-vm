use super::{write_trace_parts_buffered, CairoRunOutput, EncodeTraceError};
use crate::{
    air_public_input::{PublicInput, PublicInputError},
    vm::{
        errors::trace_errors::TraceError,
        runners::cairo_runner::CairoRunner,
        trace::{
            trace_entry::{RelocatedTraceEntry, TraceEntry, TraceSummary},
            TracePrefix, TraceRows,
        },
    },
};
use std::io::{BufWriter, Write};

mod padding;

/// A completed execution trace ready for file output, retaining compressed proof padding.
pub struct TraceFile {
    prefix: TracePrefix,
    repeated: Option<(RelocatedTraceEntry, usize)>,
    relocation_table: Vec<usize>,
    execution_base: usize,
}

impl TraceFile {
    /// Takes the raw trace from a completed run with trace relocation disabled.
    /// Checks every distinct stored row before the caller creates any output file.
    pub(super) fn take_from(runner: &mut CairoRunner) -> Result<Self, TraceError> {
        if runner.relocated_trace.is_some() {
            return Err(TraceError::AlreadyRelocated);
        }
        let trace = runner
            .vm
            .trace
            .as_mut()
            .ok_or(TraceError::TraceNotEnabled)?;
        let table = match &runner.vm.relocation_table {
            Some(table) => table.clone(),
            None => runner.vm.segments.relocate_segments()?,
        };
        let execution_base = *table.get(1).ok_or(TraceError::NoRelocationFound)?;
        let (prefix, repeated) = trace.parts();
        // Every compact row has PC in segment zero and three u32 offsets. A
        // bound on the two segment bases proves relocation for the whole prefix.
        let safe_base = usize::MAX - u32::MAX as usize;
        if !matches!(prefix, TraceRows::Program(_))
            || table[0] > safe_base
            || execution_base > safe_base
        {
            for entry in prefix.iter() {
                RelocatedTraceEntry::relocate(&entry, &table, execution_base)?;
            }
        }
        let repeated = repeated
            .map(|(row, count)| {
                RelocatedTraceEntry::relocate(row, &table, execution_base).map(|row| (row, count))
            })
            .transpose()?;

        let (prefix, _) = runner
            .vm
            .trace
            .take()
            .expect("trace checked above")
            .into_parts();
        if runner.vm.relocation_table.is_none() {
            runner.vm.relocation_table = Some(table.clone());
        }
        Ok(Self {
            prefix,
            repeated,
            relocation_table: table,
            execution_base,
        })
    }

    fn relocate(&self, entry: &TraceEntry) -> RelocatedTraceEntry {
        RelocatedTraceEntry::relocate(entry, &self.relocation_table, self.execution_base)
            .expect("all trace rows were validated with this relocation table")
    }

    /// Writes consecutive little-endian (ap, fp, pc) records, leaving flushing to the caller.
    pub fn write_buffered<W: Write>(
        &self,
        dest: &mut BufWriter<W>,
    ) -> Result<(), EncodeTraceError> {
        self.write_parts(self.repeated.as_ref(), dest)
    }

    fn write_parts<W: Write>(
        &self,
        repeated: Option<&(RelocatedTraceEntry, usize)>,
        dest: &mut BufWriter<W>,
    ) -> Result<(), EncodeTraceError> {
        match &self.prefix {
            TracePrefix::Full(rows) => {
                write_trace_parts_buffered(rows, |row| self.relocate(row), repeated, dest)
            }
            TracePrefix::Program(trace) => {
                let encode = |rows: &[_], tail, dest: &mut BufWriter<W>| {
                    write_trace_parts_buffered(
                        rows,
                        |row: &crate::vm::trace::ProgramRow| self.relocate(&row.expand()),
                        tail,
                        dest,
                    )
                };
                if let Some(rows) = trace.plain_rows() {
                    return encode(rows, repeated, dest);
                }
                // Present complete batches to the existing writer so a failed flush
                // still points at exactly the original logical row.
                let mut batch =
                    [crate::vm::trace::ProgramRow::default(); super::TRACE_BATCH_ENTRIES];
                let mut rows = trace.iter();
                let mut written = 0;
                loop {
                    let mut count = 0;
                    for (dst, row) in batch.iter_mut().zip(rows.by_ref()) {
                        *dst = row;
                        count += 1;
                    }
                    let last = written + count == self.prefix.len();
                    let tail = if last { repeated } else { None };
                    encode(&batch[..count], tail, dest)
                        .map_err(|EncodeTraceError(i, e)| EncodeTraceError(written + i, e))?;
                    written += count;
                    if last {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn summary(&self) -> TraceSummary {
        let repeated_row = || self.repeated.as_ref().map(|(row, _)| row.clone());
        let first = self
            .prefix
            .rows()
            .iter()
            .next()
            .map(|row| self.relocate(&row))
            .or_else(repeated_row);
        let last = repeated_row().or_else(|| {
            self.prefix
                .rows()
                .iter()
                .next_back()
                .map(|row| self.relocate(&row))
        });
        TraceSummary {
            endpoints: first.zip(last),
            len: self.prefix.len() + self.repeated.as_ref().map_or(0, |(_, count)| *count),
        }
    }
}

impl CairoRunOutput {
    /// Builds public input from the completed run's trace endpoints and public memory cells.
    pub fn get_air_public_input(&self) -> Result<PublicInput<'_>, PublicInputError> {
        let runner = self.runner();
        let trace = match self.trace_file() {
            Some(trace) => Some(trace.summary()),
            None => runner.relocated_trace.as_deref().map(TraceSummary::from),
        };
        runner.get_air_public_input_with_trace(trace, |address| self.public_memory_value(address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cairo_run::{cairo_run, write_encoded_trace, Cairo0RunConfig},
        hint_processor::builtin_hint_processor::builtin_hint_processor_definition::BuiltinHintProcessor,
        types::program::Program,
        vm::{errors::memory_errors::MemoryError, trace::TraceStorage},
    };

    fn runner() -> CairoRunner {
        CairoRunner::new(
            &Program::default(),
            &Cairo0RunConfig::default().run_config().unwrap(),
        )
    }

    fn row(segment: isize) -> TraceEntry {
        TraceEntry {
            pc: (segment, 7).into(),
            ap: 3,
            fp: 8,
        }
    }

    #[test]
    fn affine_trace_file_matches_every_byte_and_failure_boundary() {
        use crate::cairo_run::buffered_trace_tests::{run_with_writer, Action};
        use std::io::ErrorKind;
        let mut runner = runner();
        runner.vm.relocation_table = Some(vec![1, 457]);
        let mut trace = TraceStorage::program();
        // Reach a normal recording capacity large enough to hold a full batch.
        for i in 0..1025 {
            trace.push(TraceEntry {
                pc: (0, i % 23).into(),
                ap: i,
                fp: 8,
            });
        }
        let template = [(19, 1040, 1035), (27, 1044, 1035), (2, 1044, 1044)];
        trace.push_program_frames(template.into_iter(), 289, 6);
        trace.push(row(0));
        trace.extend_repeated_in_capacity(row(0), 19);
        let reference: Vec<_> = trace
            .parts()
            .0
            .iter()
            .chain(std::iter::repeat_n(row(0), 19))
            .map(|r| RelocatedTraceEntry::relocate(&r, &[1, 457], 457).unwrap())
            .collect();
        runner.vm.trace = Some(trace);
        let file = TraceFile::take_from(&mut runner).unwrap();
        assert_eq!(file.summary().len, reference.len());
        assert_eq!(
            file.summary().endpoints,
            reference.first().cloned().zip(reference.last().cloned())
        );
        for capacity in [0, 39, 3 * 8192] {
            for prefill in [0, 1, capacity].into_iter().filter(|n| *n <= capacity) {
                for actions in [
                    vec![],
                    vec![Action::Error(ErrorKind::Other)],
                    vec![
                        Action::Short(13),
                        Action::Error(ErrorKind::Interrupted),
                        Action::Zero,
                    ],
                ] {
                    let expected = run_with_writer(capacity, prefill, &actions, true, |w| {
                        write_encoded_trace(&reference, w)
                    });
                    let actual = run_with_writer(capacity, prefill, &actions, true, |w| {
                        file.write_buffered(w)
                    });
                    assert_eq!(
                        actual, expected,
                        "capacity={capacity} prefill={prefill} actions={actions:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn compact_trace_with_large_bases_uses_the_same_relocated_registers() {
        let mut runner = runner();
        let mut entries = TraceStorage::program();
        entries.push(row(0));
        runner.vm.trace = Some(entries);
        runner.vm.relocation_table = Some(vec![usize::MAX - 7, usize::MAX - 8]);
        let trace = TraceFile::take_from(&mut runner).unwrap();
        let mut writer = BufWriter::with_capacity(8, Vec::new());
        trace.write_buffered(&mut writer).unwrap();
        let expected = [
            (usize::MAX - 5) as u64,
            usize::MAX as u64,
            usize::MAX as u64,
        ]
        .map(u64::to_le_bytes);
        assert_eq!(writer.into_inner().unwrap(), expected.as_flattened());
    }

    #[test]
    fn take_validates_the_whole_trace_before_consuming_it() {
        let mut runner = runner();
        assert_eq!(
            TraceFile::take_from(&mut runner).err(),
            Some(TraceError::TraceNotEnabled)
        );
        runner.vm.relocation_table = Some(vec![1, 21, 100]);
        let mut prefix = Vec::with_capacity(20);
        prefix.extend([row(0), row(2)]);
        let mut storage = TraceStorage::from(prefix);
        storage.extend_repeated_in_capacity(row(-1), 9);
        runner.vm.trace = Some(storage);
        assert_eq!(
            TraceFile::take_from(&mut runner).err(),
            Some(TraceError::MemoryError(
                MemoryError::AddressInTemporarySegment(-1)
            ))
        );
        assert!(runner.vm.trace.as_ref().unwrap().is_deferred());
        runner.vm.relocation_table = Some(vec![1, 21]);
        assert_eq!(
            TraceFile::take_from(&mut runner).err(),
            Some(TraceError::NoRelocationFound)
        );

        runner.vm.trace = Some(vec![row(2)].into());
        runner.vm.relocation_table = Some(vec![1, 21, 100]);
        let trace = TraceFile::take_from(&mut runner).unwrap();
        let mut encoded = BufWriter::new(Vec::new());
        trace.write_buffered(&mut encoded).unwrap();
        let expected = [24_u64, 29, 107].map(u64::to_le_bytes);
        assert_eq!(encoded.into_inner().unwrap(), expected.as_flattened());
        assert!(runner.vm.trace.is_none());
    }

    #[test]
    fn trace_summary_and_file_include_a_tail_without_a_prefix() {
        for expand in [false, true] {
            let mut runner = runner();
            runner.vm.relocation_table = Some(vec![1, 21, 100]);
            let mut storage = TraceStorage::from(Vec::with_capacity(20));
            storage.extend_repeated_in_capacity(row(2), 8);
            if expand {
                assert_eq!(storage[7], row(2));
            }
            runner.vm.trace = Some(storage);
            let file = TraceFile::take_from(&mut runner).unwrap();
            let summary = file.summary();
            let row = RelocatedTraceEntry {
                pc: 107,
                ap: 24,
                fp: 29,
            };
            assert_eq!(summary.len, 8);
            assert_eq!(summary.endpoints, Some((row.clone(), row.clone())));
            let mut expected = Vec::new();
            let dense = vec![row; summary.len];
            write_encoded_trace(&dense, &mut expected).unwrap();
            let mut writer = BufWriter::with_capacity(24 * 1024, Vec::new());
            file.write_buffered(&mut writer).unwrap();
            assert_eq!(writer.into_inner().unwrap(), expected);
        }
    }

    #[test]
    fn proof_file_matches_dense_trace_and_air_for_padded_and_unpadded_runs() {
        let program = include_bytes!("../../../cairo_programs/proof_programs/fibonacci.json");
        for disable_trace_padding in [false, true] {
            let mut config = Cairo0RunConfig {
                trace_enabled: true,
                proof_mode: true,
                fill_holes: true,
                relocate_mem: true,
                disable_trace_padding,
                ..Default::default()
            };
            let dense =
                cairo_run(program, &config, &mut BuiltinHintProcessor::new_empty()).unwrap();
            let mut expected = Vec::new();
            write_encoded_trace(dense.relocated_trace.as_ref().unwrap(), &mut expected).unwrap();
            let air = |input: PublicInput<'_>| serde_json::to_value(input).unwrap();
            let expected_air = air(dense.get_air_public_input().unwrap());
            for (stream_memory, stream_trace) in [(false, true), (true, false), (true, true)] {
                config.relocate_trace = !stream_trace;
                config.relocate_mem = !stream_memory;
                let runner =
                    cairo_run(program, &config, &mut BuiltinHintProcessor::new_empty()).unwrap();
                let output = CairoRunOutput::new(runner, stream_memory, stream_trace).unwrap();
                if let Some(trace) = output.trace_file() {
                    let mut writer = BufWriter::with_capacity(24 * 1024, Vec::new());
                    trace.write_buffered(&mut writer).unwrap();
                    assert_eq!(writer.into_inner().unwrap(), expected);
                }
                assert_eq!(air(output.get_air_public_input().unwrap()), expected_air);
            }
        }
    }
}
