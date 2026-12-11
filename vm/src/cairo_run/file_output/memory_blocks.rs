use super::{memory_value_bytes, CairoRunOutput};
use crate::cairo_run::{write_buffered_records, write_memory_entry, EncodeTraceError};
use std::io::{BufWriter, Write};

const ADDRESS_BYTES: usize = size_of::<u64>();
const RECORD_BYTES: usize = ADDRESS_BYTES + 32;

impl CairoRunOutput {
    /// Writes relocated memory in bounded blocks, preserving flush boundaries and error addresses.
    pub fn write_memory_buffered<W: Write>(
        &self,
        dest: &mut BufWriter<W>,
    ) -> Result<(), EncodeTraceError> {
        if self.memory_len.is_none() {
            return self.write_memory(dest);
        }
        let bases = self
            .runner
            .vm
            .relocation_table
            .as_deref()
            .expect("prepared memory");
        write_buffered_records(
            self.memory_cells(bases),
            dest,
            |address, cell, dest| {
                write_memory_entry(address, || memory_value_bytes(cell, bases), dest)
            },
            |address, cell, bytes: &mut [u8; RECORD_BYTES]| {
                bytes[..ADDRESS_BYTES].copy_from_slice(&(address as u64).to_le_bytes());
                bytes[ADDRESS_BYTES..].copy_from_slice(&memory_value_bytes(cell, bases));
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cairo_run::BATCH_RECORDS, vm::vm_memory::memory::MemoryCell};
    use crate::{
        cairo_run::{
            buffered_trace_tests::{run_with_writer, Action},
            write_encoded_memory, Cairo0RunConfig,
        },
        types::{program::Program, relocatable::Relocatable},
        vm::runners::cairo_runner::CairoRunner,
        Felt252,
    };
    use proptest::prelude::*;
    use std::io::ErrorKind;

    proptest! {
        #[test]
        fn blocks_match_dense_relocation_for_raw_felts_pointers_and_holes(
            entries in prop::collection::vec((any::<u8>(), any::<[u64; 4]>()), 1..384),
            overlapping in any::<bool>(),
        ) {
            let make = || {
                let config = Cairo0RunConfig::default().run_config().unwrap();
                let mut runner = CairoRunner::new(&Program::default(), &config);
                runner.vm.add_memory_segment();
                runner.vm.add_memory_segment();
                for (offset, (kind, raw)) in entries.iter().enumerate() {
                    let mut cell = match kind % 4 {
                        0 => MemoryCell::NONE,
                        1 => MemoryCell::new(Relocatable::from((1, offset * 3)).into()),
                        _ => {
                            let mut raw = *raw;
                            raw[0] &= 0x0fff_ffff_ffff_ffff;
                            MemoryCell::new(Felt252::from_raw(raw).into())
                        }
                    };
                    if kind & 4 != 0 { cell.mark_accessed(); }
                    runner.vm.segments.memory.data[0].push(cell);
                }
                runner.vm.segments.memory.insert((1, 0).into(), Felt252::MAX).unwrap();
                runner.vm.segments.segment_sizes.insert(0, if overlapping {0} else {entries.len() + 100});
                runner
            };
            let mut reference = make();
            reference.relocate(true, false).unwrap();
            let mut bytes = Vec::new();
            write_encoded_memory(&reference.relocated_memory, &mut bytes).unwrap();
            let output = CairoRunOutput::new(make(), true, false).unwrap();
            let mut writer = BufWriter::with_capacity(RECORD_BYTES * (BATCH_RECORDS + 1), Vec::new());
            output.write_memory_buffered(&mut writer).unwrap();
            prop_assert_eq!(writer.into_inner().unwrap(), bytes);
            if !overlapping {
                prop_assert_eq!(output.runner.relocated_memory.capacity(), 0);
            }
        }
    }

    #[test]
    fn buffered_memory_preserves_bytes_callbacks_errors_and_partial_flushes() {
        let config = Cairo0RunConfig::default().run_config().unwrap();
        let mut runner = CairoRunner::new(&Program::default(), &config);
        for _ in 0..3 {
            runner.vm.add_memory_segment();
        }
        for i in 0..(BATCH_RECORDS * 6) {
            let segment = (i / (BATCH_RECORDS * 2)) as isize;
            let offset = i % (BATCH_RECORDS * 2);
            let address = (segment, offset).into();
            match i % 7 {
                0 | 1 => continue,
                2 => runner
                    .vm
                    .segments
                    .memory
                    .insert(address, Relocatable::from((2, i)))
                    .unwrap(),
                _ => runner
                    .vm
                    .segments
                    .memory
                    .insert(address, Felt252::from_raw([0, i as u64, u64::MAX, 75]))
                    .unwrap(),
            }
        }
        runner
            .vm
            .segments
            .segment_sizes
            .insert(1, BATCH_RECORDS * 8);
        let output = CairoRunOutput::new(runner, true, false).unwrap();
        assert!(output.runner.relocated_memory.is_empty());
        for capacity in [
            0,
            39,
            RECORD_BYTES * BATCH_RECORDS,
            RECORD_BYTES * (BATCH_RECORDS + 1),
            RECORD_BYTES * BATCH_RECORDS * 2,
        ] {
            for prefill in [0, 1, RECORD_BYTES, capacity]
                .into_iter()
                .filter(|v| *v <= capacity)
            {
                for actions in [
                    vec![],
                    vec![Action::Error(ErrorKind::Other)],
                    vec![
                        Action::Short(13),
                        Action::Error(ErrorKind::Interrupted),
                        Action::Zero,
                    ],
                    vec![
                        Action::Short(capacity),
                        Action::Short(1),
                        Action::Error(ErrorKind::Other),
                    ],
                ] {
                    let expected = run_with_writer(capacity, prefill, &actions, true, |w| {
                        output.write_memory(w)
                    });
                    let actual = run_with_writer(capacity, prefill, &actions, true, |w| {
                        output.write_memory_buffered(w)
                    });
                    assert_eq!(
                        actual, expected,
                        "capacity={capacity}, prefill={prefill}, actions={actions:?}"
                    );
                }
            }
        }
    }
}
