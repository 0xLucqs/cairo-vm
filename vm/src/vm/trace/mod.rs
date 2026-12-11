mod trace_prefix;
pub(crate) use trace_prefix::{ProgramRow, TracePrefix, TraceRows};
mod trace_storage;
pub(crate) use trace_storage::TraceStorage;

pub mod trace_entry {
    use serde::{Deserialize, Serialize};

    use crate::{
        types::relocatable::Relocatable,
        vm::errors::{memory_errors::MemoryError, trace_errors::TraceError},
    };

    ///A trace entry for every instruction that was executed.
    ///Holds the register values before the instruction was executed.
    ///Register values for ap & fp are represented as their offsets, as their indexes will always be 1
    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize, Clone)]
    pub struct TraceEntry {
        pub pc: Relocatable,
        pub ap: usize,
        pub fp: usize,
    }

    /// A trace entry for every instruction that was executed.
    /// Holds the register values before the instruction was executed, after going through the relocation process
    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize, Clone)]
    pub struct RelocatedTraceEntry {
        pub pc: usize,
        pub ap: usize,
        pub fp: usize,
    }

    impl RelocatedTraceEntry {
        pub(crate) fn relocate(
            entry: &TraceEntry,
            relocation_table: &[usize],
            execution_base: usize,
        ) -> Result<Self, TraceError> {
            Ok(Self {
                pc: relocate_trace_register(entry.pc, relocation_table)?,
                ap: entry.ap + execution_base,
                fp: entry.fp + execution_base,
            })
        }
    }

    pub(crate) struct TraceSummary {
        pub endpoints: Option<(RelocatedTraceEntry, RelocatedTraceEntry)>,
        pub len: usize,
    }

    impl From<&[RelocatedTraceEntry]> for TraceSummary {
        fn from(entries: &[RelocatedTraceEntry]) -> Self {
            Self {
                endpoints: entries.first().cloned().zip(entries.last().cloned()),
                len: entries.len(),
            }
        }
    }

    pub fn relocate_trace_register(
        value: Relocatable,
        relocation_table: &[usize],
    ) -> Result<usize, TraceError> {
        let segment_index: usize = value.segment_index.try_into().map_err(|_| {
            TraceError::MemoryError(MemoryError::AddressInTemporarySegment(value.segment_index))
        })?;

        if relocation_table.len() <= segment_index {
            return Err(TraceError::NoRelocationFound);
        }
        Ok(relocation_table[segment_index] + value.offset)
    }
}
