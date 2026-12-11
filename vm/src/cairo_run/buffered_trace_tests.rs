use super::*;
use std::{
    collections::VecDeque,
    io::{self, BufWriter, Write},
};

const BATCH_BYTES: usize = 256 * 24;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Short(usize),
    Error(io::ErrorKind),
    Zero,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct Inner {
    actions: VecDeque<Action>,
    requested: Vec<Vec<u8>>,
    accepted: Vec<u8>,
    direct_write_all: usize,
    flushes: usize,
    fail_flush: bool,
}

impl Inner {
    pub(super) fn scripted(actions: &[Action], fail_flush: bool) -> Self {
        Self {
            actions: actions.iter().cloned().collect(),
            fail_flush,
            ..Default::default()
        }
    }
}

impl Write for Inner {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.requested.push(bytes.to_vec());
        let count = match self.actions.pop_front() {
            Some(Action::Short(limit)) => limit.min(bytes.len()),
            Some(Action::Error(kind)) => return Err(io::Error::new(kind, "scripted write")),
            Some(Action::Zero) => return Ok(0),
            None => bytes.len(),
        };
        self.accepted.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        self.direct_write_all += 1;
        while !bytes.is_empty() {
            match self.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => bytes = &bytes[count..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        if self.fail_flush {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "scripted flush",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Outcome {
    encode: Result<(), usize>,
    flush: Option<Result<(), (io::ErrorKind, String)>>,
    inner: Inner,
    buffered: Vec<u8>,
}

fn run(
    trace: &[RelocatedTraceEntry],
    capacity: usize,
    prefill: usize,
    actions: &[Action],
    fail_flush: bool,
    batched: bool,
) -> Outcome {
    run_with_writer(capacity, prefill, actions, fail_flush, |writer| {
        if batched {
            write_encoded_trace_buffered(trace, writer)
        } else {
            write_encoded_trace(trace, writer)
        }
    })
}

pub(super) fn run_with_writer(
    capacity: usize,
    prefill: usize,
    actions: &[Action],
    fail_flush: bool,
    encode: impl FnOnce(&mut BufWriter<Inner>) -> Result<(), EncodeTraceError>,
) -> Outcome {
    let inner = Inner::scripted(actions, fail_flush);
    let mut writer = BufWriter::with_capacity(capacity, inner);
    if prefill != 0 {
        let first = prefill / 2;
        // Two smaller writes fill the buffer; a capacity-sized write would bypass it.
        Write::write_all(&mut writer, &vec![0xab; first]).unwrap();
        Write::write_all(&mut writer, &vec![0xab; prefill - first]).unwrap();
        assert_eq!(writer.buffer().len(), prefill);
    }
    let encode = encode(&mut writer).map_err(|error| error.0);
    let flush = encode
        .is_ok()
        .then(|| Write::flush(&mut writer).map_err(|e| (e.kind(), e.to_string())));
    let (inner, buffered) = writer.into_parts();
    Outcome {
        encode,
        flush,
        inner,
        buffered: buffered.unwrap(),
    }
}

#[test]
fn repeated_padding_preserves_partial_batches_and_write_failures() {
    for prefix_len in [0, 1, 255, 256, 257, 513] {
        let prefix = trace(prefix_len);
        let repeated = (
            RelocatedTraceEntry {
                pc: 123,
                ap: 456,
                fp: 789,
            },
            1025,
        );
        let mut dense = prefix.clone();
        dense.resize(prefix_len + repeated.1, repeated.0.clone());
        for (capacity, prefill) in [
            (7, 3),
            (2 * BATCH_BYTES, 0),
            (3 * BATCH_BYTES, 8),
            (BATCH_BYTES + 24, 24),
            (2 * BATCH_BYTES, BATCH_BYTES),
            (2 * BATCH_BYTES, 2 * BATCH_BYTES),
        ] {
            for actions in [
                vec![],
                vec![
                    Action::Short(13),
                    Action::Error(io::ErrorKind::Interrupted),
                    Action::Zero,
                ],
                vec![
                    Action::Short(capacity),
                    Action::Short(1),
                    Action::Error(io::ErrorKind::Other),
                ],
            ] {
                let expected = run(&dense, capacity, prefill, &actions, true, false);
                let actual = run_with_writer(capacity, prefill, &actions, true, |writer| {
                    write_trace_parts_buffered(prefix.iter().cloned(), Some(&repeated), writer)
                });
                assert_eq!(actual, expected, "prefix_len={prefix_len}, capacity={capacity}, prefill={prefill}, actions={actions:?}");
            }
        }
    }
}

fn trace(length: usize) -> Vec<RelocatedTraceEntry> {
    (0..length)
        .map(|index| RelocatedTraceEntry {
            ap: usize::MAX - index,
            fp: index.wrapping_mul(17),
            pc: index.wrapping_mul(31),
        })
        .collect()
}

#[test]
fn buffered_trace_preserves_bytes_inner_calls_and_existing_buffers() {
    for capacity in [
        0,
        8,
        23,
        24,
        48,
        BATCH_BYTES,
        BATCH_BYTES + 24,
        2 * BATCH_BYTES,
        4 * BATCH_BYTES,
        3 * 1024 * 1024,
    ] {
        let mut prefills = vec![0, 1, 8, 24, BATCH_BYTES, capacity];
        prefills.retain(|n| *n <= capacity);
        prefills.sort_unstable();
        prefills.dedup();
        for prefill in prefills {
            for length in [0, 1, 255, 256, 257] {
                let entries = trace(length);
                let ordinary = run(&entries, capacity, prefill, &[], false, false);
                let batched = run(&entries, capacity, prefill, &[], false, true);
                assert_eq!(
                    batched, ordinary,
                    "capacity={capacity}, prefill={prefill}, entries={length}"
                );
            }
        }
    }
}

#[test]
fn buffered_trace_preserves_short_writes_interruptions_and_error_prefixes() {
    let scripts = [
        vec![
            Action::Short(7),
            Action::Error(io::ErrorKind::Interrupted),
            Action::Short(11),
            Action::Error(io::ErrorKind::Other),
        ],
        vec![Action::Short(19), Action::Zero],
        vec![Action::Error(io::ErrorKind::PermissionDenied)],
        vec![
            Action::Short(7),
            Action::Error(io::ErrorKind::Interrupted),
            Action::Short(11),
        ],
    ];
    for capacity in [2 * BATCH_BYTES, 4 * BATCH_BYTES, 3 * 1024 * 1024] {
        let entries = trace(capacity / 24 + 257);
        for script in &scripts {
            for prefill in [0, BATCH_BYTES, capacity] {
                let ordinary = run(&entries, capacity, prefill, script, false, false);
                let batched = run(&entries, capacity, prefill, script, false, true);
                assert_eq!(
                    batched, ordinary,
                    "capacity={capacity}, prefill={prefill}, script={script:?}"
                );
            }
        }
    }
}

#[test]
fn buffered_trace_keeps_final_flush_errors_distinct() {
    for length in [0, 1, 256, 257] {
        let entries = trace(length);
        let ordinary = run(&entries, 2 * BATCH_BYTES, 0, &[], true, false);
        let batched = run(&entries, 2 * BATCH_BYTES, 0, &[], true, true);
        assert_eq!(batched.encode, Ok(()));
        assert!(batched.flush.as_ref().unwrap().is_err());
        assert_eq!(batched, ordinary);
    }
}
