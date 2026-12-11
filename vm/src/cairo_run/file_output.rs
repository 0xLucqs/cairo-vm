use super::{write_encoded_memory, BinaryWrite, EncodeTraceError, TraceFile};
use crate::{
    types::relocatable::{relocate_address, relocate_value},
    vm::{
        errors::{trace_errors::TraceError, vm_errors::VirtualMachineError},
        runners::cairo_runner::CairoRunner,
        vm_memory::memory::MemoryCell,
    },
};

mod memory_blocks;

fn memory_value_bytes(cell: &MemoryCell, bases: &[usize]) -> [u8; 32] {
    if let Some(pointer) = cell.as_relocatable() {
        let mut bytes = [0; 32];
        let target = bases[pointer.segment_index as usize] + pointer.offset;
        bytes[..8].copy_from_slice(&(target as u64).to_le_bytes());
        bytes
    } else {
        cell.as_felt()
            .expect("populated integer cell")
            .to_bytes_le()
    }
}

/// A completed run prepared for file export. Owning the runner keeps the segments
/// and their validated relocation bases together until the last byte is written.
pub struct CairoRunOutput {
    runner: CairoRunner,
    memory_len: Option<usize>,
    trace_file: Option<TraceFile>,
}

impl CairoRunOutput {
    /// Prepare deferred memory and trace exports, in the same order as runner relocation.
    /// A caller requesting a deferred export should disable its eager relocation at run time.
    pub fn new(
        mut runner: CairoRunner,
        stream_memory: bool,
        stream_trace: bool,
    ) -> Result<Self, TraceError> {
        let memory_len = if stream_memory && runner.relocated_memory.is_empty() {
            Self::prepare_memory(&mut runner)?
        } else {
            None
        };
        let trace_file = stream_trace
            .then(|| TraceFile::take_from(&mut runner))
            .transpose()?;
        Ok(Self {
            runner,
            memory_len,
            trace_file,
        })
    }

    fn prepare_memory(runner: &mut CairoRunner) -> Result<Option<usize>, TraceError> {
        runner.vm.segments.compute_effective_sizes();
        let bases = runner.vm.segments.relocate_segments()?;
        let segments = &runner.vm.segments.memory.data;
        // Finalized segment sizes can differ from their physical lengths. For an
        // overlapping layout the dense implementation defines last-write precedence.
        if bases.len() != segments.len()
            || segments.iter().enumerate().any(|(i, segment)| {
                bases[i]
                    .checked_add(segment.len())
                    .is_none_or(|end| bases.get(i + 1).is_some_and(|&next| end > next))
            })
        {
            runner.relocate(true, false)?;
            return Ok(None);
        }
        let mut len = 1;
        for (segment, &base) in segments.iter().zip(&bases) {
            // The dense exporter extends to the relocated address on a value, but
            // only appends holes in a segment that contains no values at all.
            if segment.iter().any(|cell| cell.is_some()) {
                len = base + segment.len();
            } else {
                len += segment.len();
            }
            for pointer in segment.iter().filter_map(|cell| cell.as_relocatable()) {
                relocate_address(pointer, &bases)?;
            }
        }
        runner.vm.relocation_table = Some(bases);
        Ok(Some(len))
    }

    pub(super) fn public_memory_value(&self, address: usize) -> Option<Option<crate::Felt252>> {
        let Some(len) = self.memory_len else {
            return self.runner.relocated_memory.get(address).copied();
        };
        if address >= len {
            return None;
        }
        let bases = self
            .runner
            .vm
            .relocation_table
            .as_ref()
            .expect("prepared memory");
        let value = bases
            .partition_point(|&base| base <= address)
            .checked_sub(1)
            .and_then(|i| self.runner.vm.segments.memory.data[i].get(address - bases[i]))
            .and_then(|cell| cell.get_value())
            .map(|value| relocate_value(value, bases).expect("validated relocation"));
        Some(value)
    }

    pub fn runner(&self) -> &CairoRunner {
        &self.runner
    }

    pub fn trace_file(&self) -> Option<&TraceFile> {
        self.trace_file.as_ref()
    }

    pub fn write_output(
        &mut self,
        writer: &mut impl core::fmt::Write,
    ) -> Result<(), VirtualMachineError> {
        self.runner.vm.write_output(writer)
    }

    /// Serialize populated addresses in order. A relocated pointer is already a
    /// canonical nonnegative integer, so its little-endian bytes need no field conversion.
    pub fn write_memory(&self, dest: &mut impl BinaryWrite) -> Result<(), EncodeTraceError> {
        if self.memory_len.is_none() {
            return write_encoded_memory(&self.runner.relocated_memory, dest);
        }
        let bases = self
            .runner
            .vm
            .relocation_table
            .as_ref()
            .expect("prepared memory");
        for (segment, &base) in self.runner.vm.segments.memory.data.iter().zip(bases) {
            for (offset, cell) in segment.iter().enumerate() {
                if cell.is_none() {
                    continue;
                }
                let address = base + offset;
                dest.write_all(&(address as u64).to_le_bytes())
                    .map_err(|e| EncodeTraceError(address, e))?;
                let value = memory_value_bytes(cell, bases);
                dest.write_all(&value)
                    .map_err(|e| EncodeTraceError(address, e))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cairo_run::{Cairo0RunConfig, WriteError},
        types::{program::Program, relocatable::Relocatable},
        vm::{errors::memory_errors::MemoryError, vm_memory::memory::MemoryCell},
        Felt252,
    };

    fn fixture(overlapping: bool) -> CairoRunner {
        let config = Cairo0RunConfig::default().run_config().unwrap();
        let mut runner = CairoRunner::new(&Program::default(), &config);
        for _ in 0..5 {
            runner.vm.add_memory_segment();
        }
        let memory = &mut runner.vm.segments.memory;
        memory.insert((0, 0).into(), Felt252::MAX).unwrap();
        memory
            .insert((0, 3).into(), Relocatable::from((4, 33)))
            .unwrap();
        memory.insert((2, 1).into(), Felt252::ONE).unwrap();
        memory.data[0][0].mark_accessed();
        memory.data[2].push(MemoryCell::NONE);
        memory.data[4].resize(4, MemoryCell::NONE);
        runner
            .vm
            .segments
            .segment_sizes
            .insert(0, if overlapping { 1 } else { 6 });
        runner.vm.segments.segment_sizes.insert(2, 17);
        runner
    }

    #[test]
    fn segment_export_matches_dense_bytes_public_addresses_and_write_errors() {
        struct Recorder {
            limit: usize,
            writes: Vec<Vec<u8>>,
        }
        impl BinaryWrite for Recorder {
            fn write_all(&mut self, data: &[u8]) -> Result<(), WriteError> {
                if self.writes.len() == self.limit {
                    return Err(WriteError);
                }
                self.writes.push(data.to_vec());
                Ok(())
            }
        }
        for overlapping in [false, true] {
            let mut reference = fixture(overlapping);
            reference.relocate(true, false).unwrap();
            let actual = CairoRunOutput::new(fixture(overlapping), true, false).unwrap();
            assert_eq!(actual.memory_len.is_none(), overlapping);
            for i in 0..=reference.relocated_memory.len() + 1 {
                assert_eq!(
                    actual.public_memory_value(i),
                    reference.relocated_memory.get(i).copied(),
                    "overlapping={overlapping} address={i}"
                );
            }
            for limit in 0..=8 {
                let mut writer = Recorder {
                    limit,
                    writes: Vec::new(),
                };
                let mut expected = Recorder {
                    limit,
                    writes: Vec::new(),
                };
                assert_eq!(
                    actual.write_memory(&mut writer).map_err(|e| e.0),
                    write_encoded_memory(&reference.relocated_memory, &mut expected)
                        .map_err(|e| e.0)
                );
                assert_eq!(
                    writer.writes, expected.writes,
                    "overlapping={overlapping} limit={limit}"
                );
            }
        }
    }

    #[test]
    fn memory_relocation_errors_precede_trace_preparation() {
        for (index, error) in [
            (-1, MemoryError::TemporarySegmentInRelocation(-1)),
            (5, MemoryError::Relocation),
        ] {
            let mut runner = fixture(false);
            runner
                .vm
                .segments
                .memory
                .insert((0, 1).into(), Relocatable::from((index, 0)))
                .unwrap();
            assert_eq!(
                CairoRunOutput::new(runner, true, true).err(),
                Some(TraceError::MemoryError(error))
            );
        }
    }
}
