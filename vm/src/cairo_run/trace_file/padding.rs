use super::{EncodeTraceError, TraceFile};
use crate::cairo_run::WriteError;
use std::io::{BufWriter, ErrorKind, Write};

const ROW_BYTES: usize = 3 * size_of::<u64>();

impl TraceFile {
    /// Stream a trace, reusing one encoded block for a long suffix of identical
    /// proof rows. The last partial or full buffer is returned for the caller's
    /// normal final flush, including its I/O error semantics.
    pub fn write_to<W: Write>(
        &self,
        mut dest: BufWriter<W>,
    ) -> Result<BufWriter<W>, EncodeTraceError> {
        let cap = dest.capacity();
        let rows_per_block = cap / ROW_BYTES;
        let Some((row, count)) = self.repeated.as_ref().filter(|(_, count)| {
            rows_per_block >= super::super::TRACE_BATCH_ENTRIES
                && cap % ROW_BYTES == 0
                && dest.buffer().len() % ROW_BYTES == 0
                && count / rows_per_block >= 4
        }) else {
            self.write_buffered(&mut dest)?;
            return Ok(dest);
        };
        let mut tile = Vec::new();
        if tile.try_reserve_exact(rows_per_block).is_err() {
            self.write_buffered(&mut dest)?;
            return Ok(dest);
        }
        let record = [row.ap, row.fp, row.pc].map(|v| (v as u64).to_le_bytes());
        tile.resize(rows_per_block, record);
        let bytes = tile.as_flattened().as_flattened();

        self.write_parts(None, &mut dest)?;
        let first = (cap - dest.buffer().len()) / ROW_BYTES;
        buffer_bytes(&mut dest, &bytes[..first * ROW_BYTES]);
        let mut logical_row = self.prefix.len() + first;
        let mut inner = dest
            .into_inner()
            .map_err(|_| EncodeTraceError(logical_row, WriteError))?;
        let mut left = count - first;
        while left > rows_per_block {
            // In the scalar encoder the next row triggers the full buffer's write.
            logical_row += rows_per_block;
            if let Err(pending) = drain(&mut inner, bytes) {
                // A consumed BufWriter retries its unwritten suffix on drop.
                let _ = drain(&mut inner, pending);
                return Err(EncodeTraceError(logical_row, WriteError));
            }
            left -= rows_per_block;
        }
        let mut dest = BufWriter::with_capacity(cap, inner);
        buffer_bytes(&mut dest, &bytes[..left * ROW_BYTES]);
        Ok(dest)
    }
}

/// Both writes fit in the existing buffer. A single capacity-sized write would
/// bypass an empty BufWriter and move a final flush failure into encoding.
fn buffer_bytes<W: Write>(dest: &mut BufWriter<W>, bytes: &[u8]) {
    debug_assert!(bytes.len() <= dest.capacity() - dest.buffer().len());
    let (a, b) = bytes.split_at(bytes.len() / 2);
    dest.write_all(a).expect("reserved trace buffer");
    dest.write_all(b).expect("reserved trace buffer");
}

fn drain<'a, W: Write>(writer: &mut W, mut bytes: &'a [u8]) -> Result<(), &'a [u8]> {
    while !bytes.is_empty() {
        match writer.write(bytes) {
            Ok(0) => return Err(bytes),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(bytes),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cairo_run::buffered_trace_tests::{Action, Inner},
        vm::trace::{
            trace_entry::{RelocatedTraceEntry, TraceEntry},
            TracePrefix,
        },
    };

    #[test]
    fn repeated_file_blocks_match_buffered_writes_including_retries_and_flush_errors() {
        let capacity = ROW_BYTES * 256;
        let actions = [
            vec![],
            vec![Action::Error(ErrorKind::Other)],
            vec![Action::Short(capacity), Action::Short(23), Action::Zero],
            vec![
                Action::Short(capacity),
                Action::Short(capacity),
                Action::Error(ErrorKind::Interrupted),
                Action::Short(3),
                Action::Error(ErrorKind::Other),
            ],
        ];
        for prefix_len in [0, 7, 256, 339] {
            for count in [255, 1024, 1025, 1473] {
                let file = TraceFile {
                    prefix: TracePrefix::Full(vec![
                        TraceEntry {
                            pc: (0, 3).into(),
                            ap: 19,
                            fp: 14
                        };
                        prefix_len
                    ]),
                    repeated: Some((
                        RelocatedTraceEntry {
                            pc: 99,
                            ap: 101,
                            fp: 29,
                        },
                        count,
                    )),
                    relocation_table: vec![1, 21],
                    execution_base: 21,
                };
                for prefill in [0, 1, ROW_BYTES, capacity] {
                    for script in &actions {
                        for fail_flush in [false, true] {
                            let run = |owned| {
                                let mut sink = Inner::scripted(script, fail_flush);
                                let result = {
                                    let mut dest = BufWriter::with_capacity(capacity, &mut sink);
                                    let init = vec![0x71; prefill];
                                    for part in init.chunks(capacity / 2) {
                                        dest.write_all(part).unwrap();
                                    }
                                    let result = if owned {
                                        file.write_to(dest)
                                    } else {
                                        file.write_buffered(&mut dest).map(|()| dest)
                                    };
                                    result.map_err(|e| (Some(e.0), e.to_string())).and_then(
                                        |mut dest| dest.flush().map_err(|e| (None, e.to_string())),
                                    )
                                };
                                (result, sink)
                            };
                            assert_eq!(run(true), run(false), "prefix={prefix_len}, count={count}, prefill={prefill}, script={script:?}, fail_flush={fail_flush}");
                        }
                    }
                }
            }
        }
    }
}
