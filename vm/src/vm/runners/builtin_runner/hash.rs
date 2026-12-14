use crate::air_private_input::{PrivateInput, PrivateInputPair};
use crate::types::builtin_name::BuiltinName;
use crate::types::instance_definitions::pedersen_instance_def::{
    CELLS_PER_HASH, INPUT_CELLS_PER_HASH,
};
use crate::types::relocatable::{MaybeRelocatable, Relocatable};
use crate::vm::errors::memory_errors::MemoryError;
use crate::vm::errors::runner_errors::RunnerError;
use crate::vm::errors::vm_errors::VirtualMachineError;
use crate::vm::runners::cairo_pie::BuiltinAdditionalData;
use crate::vm::vm_memory::memory::{Memory, MemoryCell};
use crate::vm::vm_memory::memory_segments::MemorySegmentManager;
use crate::Felt252;
use num_integer::Integer;
use starknet_types_core::hash::{Pedersen, StarkHash};
use std::cell::RefCell;
use std::collections::HashMap;
use std::thread;

mod pedersen;

const MODULUS: [u64; 4] = [(1_u64 << 59) + 17, 0, 0, 1];
const BATCH_SIZE: usize = 8192;
const MIN_HASHES_PER_WORKER: usize = 64;
const MAX_WORKERS: usize = 8;
type HashJob = ([Felt252; 2], Felt252);

// Workers only see unique input pairs and private output slots, never the VM.
// A failed spawn leaves the entire batch uncommitted for the scalar path.
fn hash_batch(jobs: &mut [HashJob]) -> bool {
    fn compute(chunk: &mut [HashJob]) {
        for ([x, y], result) in chunk {
            *result = pedersen::hash(x, y);
        }
    }

    let workers = (jobs.len() / MIN_HASHES_PER_WORKER).min(MAX_WORKERS);
    if workers < 2 {
        compute(jobs);
        return true;
    }
    let workers = workers.min(thread::available_parallelism().map_or(1, usize::from));
    if workers == 1 {
        compute(jobs);
        return true;
    }
    thread::scope(|scope| {
        let mut chunks = jobs.chunks_mut(jobs.len().div_ceil(workers));
        let local = chunks.next().unwrap();
        for chunk in chunks {
            if thread::Builder::new()
                .spawn_scoped(scope, || compute(chunk))
                .is_err()
            {
                return false;
            }
        }
        compute(local);
        true
    })
}

#[derive(Debug, Clone)]
pub struct HashBuiltinRunner {
    pub base: usize,
    ratio: Option<u32>,
    pub(crate) stop_ptr: Option<usize>,
    pub(crate) included: bool,
    // This act as a cache to optimize calls to deduce_memory_cell
    // Therefore need interior mutability
    // 1 at position 'n' means offset 'n' relative to base pointer
    // has been verified
    pub(self) verified_addresses: RefCell<Vec<bool>>,
    // Keep repeated input pairs cheap across instances. Each output address must
    // still be visited and added to the verified-address list for PIE export.
    last_hash: RefCell<Option<([Felt252; 2], Felt252)>>,
}

impl HashBuiltinRunner {
    pub fn new(ratio: Option<u32>, included: bool) -> Self {
        HashBuiltinRunner {
            base: 0,
            ratio,
            stop_ptr: None,
            verified_addresses: RefCell::new(Vec::new()),
            last_hash: RefCell::new(None),
            included,
        }
    }

    standard_segment!(CELLS_PER_HASH);

    pub fn ratio(&self) -> Option<u32> {
        self.ratio
    }

    pub fn deduce_memory_cell(
        &self,
        address: Relocatable,
        memory: &Memory,
    ) -> Result<Option<MaybeRelocatable>, RunnerError> {
        if address.offset.mod_floor(&(CELLS_PER_HASH as usize)) != 2
            || *self
                .verified_addresses
                .borrow()
                .get(address.offset)
                .unwrap_or(&false)
        {
            return Ok(None);
        };

        let num_a = memory.get(&MaybeRelocatable::RelocatableValue(Relocatable {
            segment_index: address.segment_index,
            offset: address.offset - 1,
        }));
        let num_b = memory.get(&MaybeRelocatable::RelocatableValue(Relocatable {
            segment_index: address.segment_index,
            offset: address.offset - 2,
        }));
        if let (Some(MaybeRelocatable::Int(num_a)), Some(MaybeRelocatable::Int(num_b))) = (
            num_a.as_ref().map(|x| x.as_ref()),
            num_b.as_ref().map(|x| x.as_ref()),
        ) {
            if self.verified_addresses.borrow().len() <= address.offset {
                self.verified_addresses
                    .borrow_mut()
                    .resize(address.offset + 1, false);
            }
            self.verified_addresses.borrow_mut()[address.offset] = true;
            let inputs = [*num_b, *num_a];
            let mut last_hash = self.last_hash.borrow_mut();
            if let Some((previous, hash)) = last_hash.as_ref() {
                if *previous == inputs {
                    return Ok(Some((*hash).into()));
                }
            }
            let result = if num_b.to_raw() < MODULUS && num_a.to_raw() < MODULUS {
                pedersen::hash(num_b, num_a)
            } else {
                Pedersen::hash(num_b, num_a)
            };
            *last_hash = Some((inputs, result));
            return Ok(Some(MaybeRelocatable::from(result)));
        }
        Ok(None)
    }

    /// Return the number of complete instances handled. The caller resumes serial
    /// deduction at the first unprocessed batch, including any temporary addresses.
    pub(super) fn verify_batches(
        &self,
        segment: &[MemoryCell],
        mut check: impl FnMut(usize, MaybeRelocatable) -> Result<(), VirtualMachineError>,
    ) -> Result<usize, VirtualMachineError> {
        const STRIDE: usize = CELLS_PER_HASH as usize;
        const OUTPUT: usize = INPUT_CELLS_PER_HASH as usize;
        let mut done = 0;
        let mut verified = self.verified_addresses.borrow_mut();
        let mut indices = HashMap::new();
        let mut jobs = Vec::new();
        let mut outputs = Vec::new();
        for batch in segment.chunks(BATCH_SIZE * STRIDE) {
            if batch.len() < 2 * MIN_HASHES_PER_WORKER * STRIDE {
                break;
            }
            indices.clear();
            jobs.clear();
            outputs.clear();
            for (i, instance) in batch.chunks_exact(STRIDE).enumerate() {
                let offset = (done + i) * STRIDE + OUTPUT;
                if verified.get(offset).copied().unwrap_or(false) {
                    continue;
                }
                let (Some(x), Some(y)) = (instance[0].as_felt(), instance[1].as_felt()) else {
                    return Ok(done);
                };
                // Never speculatively hash an invalid raw field element past an earlier error.
                if x.to_raw() >= MODULUS || y.to_raw() >= MODULUS {
                    return Ok(done);
                }
                let index = *indices.entry([x, y]).or_insert_with(|| {
                    jobs.push(([x, y], Felt252::ZERO));
                    jobs.len() - 1
                });
                outputs.push((offset, index));
            }
            if !hash_batch(&mut jobs) {
                break;
            }
            // As in deduce_memory_cell, mark even the first mismatching address,
            // but never expose later addresses or cache entries on failure.
            for &(offset, index) in &outputs {
                let (inputs, result) = jobs[index];
                if verified.len() <= offset {
                    verified.resize(offset + 1, false);
                }
                verified[offset] = true;
                self.last_hash.replace(Some((inputs, result)));
                check(offset, result.into())?;
            }
            done += batch.len() / STRIDE;
        }
        Ok(done)
    }

    pub fn get_additional_data(&self) -> BuiltinAdditionalData {
        let mut verified_addresses = Vec::new();
        for (offset, is_verified) in self.verified_addresses.borrow().iter().enumerate() {
            if *is_verified {
                verified_addresses.push(Relocatable::from((self.base as isize, offset)));
            }
        }
        BuiltinAdditionalData::Hash(verified_addresses)
    }

    pub fn extend_additional_data(
        &mut self,
        additional_data: &BuiltinAdditionalData,
    ) -> Result<(), RunnerError> {
        let additional_data = match additional_data {
            BuiltinAdditionalData::Hash(d) => d,
            BuiltinAdditionalData::Empty(_) => return Ok(()),
            _ => return Err(RunnerError::InvalidAdditionalData(BuiltinName::pedersen)),
        };
        let mut verified_addresses = self.verified_addresses.borrow_mut();
        for addr in additional_data {
            if addr.segment_index != self.base as isize {
                return Err(RunnerError::InvalidAdditionalData(BuiltinName::pedersen));
            }
            // Mark offset as verified
            if addr.offset > verified_addresses.len() {
                verified_addresses.resize(addr.offset, false);
            }
            verified_addresses.insert(addr.offset, true)
        }
        Ok(())
    }

    pub fn air_private_input(&self, memory: &Memory) -> Vec<PrivateInput> {
        super::integer_private_inputs(memory, self.base, CELLS_PER_HASH, |index, [x, y]| {
            PrivateInput::Pair(PrivateInputPair { index, x, y })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hint_processor::builtin_hint_processor::builtin_hint_processor_definition::BuiltinHintProcessor;
    use crate::types::builtin_name::BuiltinName;
    use crate::types::program::Program;
    use crate::utils::test_utils::*;
    use crate::{felt_hex, relocatable};

    use crate::vm::{errors::memory_errors::MemoryError, runners::builtin_runner::BuiltinRunner};

    const STRIDE: usize = CELLS_PER_HASH as usize;
    const OUTPUT: usize = INPUT_CELLS_PER_HASH as usize;

    // Replay the original per-address API as the reference, including its state
    // *after* a failed verification. The error stops verification mid-batch.
    fn compare_serial<const FILL_HOLES: bool>(memory: &Memory, initial: HashBuiltinRunner) {
        let serial = initial.clone();
        let batched = BuiltinRunner::Hash(initial);
        let expected = (|| {
            let mut missing = Vec::new();
            for offset in (OUTPUT..memory.data[0].len()).step_by(STRIDE) {
                let Some(value) = serial
                    .deduce_memory_cell((0, offset).into(), memory)
                    .unwrap()
                else {
                    continue;
                };
                match memory.data[0][offset].get_value() {
                    Some(actual) if actual != value => return Err((value, Some(actual))),
                    None if FILL_HOLES => missing.push((offset, MemoryCell::new(value))),
                    _ => {}
                }
            }
            Ok(missing)
        })();
        let actual = batched
            .check_output_cells::<FILL_HOLES>(memory)
            .map_err(|error| {
                let VirtualMachineError::InconsistentAutoDeduction(details) = error else {
                    panic!("unexpected verification error: {error:?}");
                };
                let (name, value, actual) = *details;
                assert_eq!(name, BuiltinName::pedersen);
                (value, actual)
            });
        assert_eq!(expected, actual);
        let BuiltinRunner::Hash(hash) = batched else {
            unreachable!()
        };
        assert_eq!(hash.get_additional_data(), serial.get_additional_data());
        assert_eq!(hash.last_hash, serial.last_hash);
        assert_eq!(hash.verified_addresses, serial.verified_addresses);
    }

    fn hash_memory(count: usize) -> Memory {
        let mut memory = Memory::new();
        let mut cells = Vec::with_capacity(count * STRIDE);
        for i in 0..count {
            let x = Felt252::from(i);
            let y = Felt252::from(count - i);
            cells.extend([
                MemoryCell::new(x.into()),
                MemoryCell::new(y.into()),
                MemoryCell::NONE,
            ]);
        }
        memory.data.push(cells);
        memory
    }

    #[test]
    fn batch_matches_serial_for_mixed_outputs_and_preverified_addresses() {
        let count = 3 * MIN_HASHES_PER_WORKER + 1;
        let mut memory = hash_memory(count);
        let hash = HashBuiltinRunner::new(Some(8), true);
        let first = hash
            .deduce_memory_cell((0, OUTPUT).into(), &memory)
            .unwrap()
            .unwrap();
        // Preverified addresses are trusted, even if a different value is present.
        memory.data[0][OUTPUT] = MemoryCell::new(Felt252::ONE.into());
        // Duplicate inputs separated by distinct pairs must still check both addresses.
        let last = (count - 1) * STRIDE;
        memory.data[0].copy_within(0..OUTPUT, STRIDE * 2);
        memory.data[0].copy_within(0..OUTPUT, last);
        memory.data[0][last + OUTPUT] = MemoryCell::new(first);
        memory.data[0][last].mark_accessed();
        memory.data[0].extend([MemoryCell::NONE; OUTPUT]);
        compare_serial::<true>(&memory, hash.clone());
        compare_serial::<false>(&memory, hash.clone());
        memory.data[0][last + OUTPUT] = MemoryCell::new((1, 5).into());
        compare_serial::<true>(&memory, hash.clone());
        memory.data[0][STRIDE * 5 + OUTPUT] = MemoryCell::new(Felt252::ZERO.into());
        compare_serial::<true>(&memory, hash.clone());
        compare_serial::<false>(&memory, hash);
    }

    #[test]
    fn batch_falls_back_for_missing_and_relocated_inputs() {
        let mut memory = hash_memory(2 * MIN_HASHES_PER_WORKER);
        memory.data[0][STRIDE] = MemoryCell::new((-1, 0).into());
        memory.data[0][STRIDE * 2] = MemoryCell::NONE;
        memory.data[0][STRIDE * 3] = MemoryCell::new((0, 0).into());
        memory
            .add_relocation_rule((-1, 0).into(), Felt252::TWO.into())
            .unwrap();
        compare_serial::<true>(&memory, HashBuiltinRunner::new(None, true));
    }

    #[test]
    fn batch_does_not_speculate_past_errors_on_noncanonical_inputs() {
        let mut memory = hash_memory(2 * MIN_HASHES_PER_WORKER);
        memory.data[0][OUTPUT] = MemoryCell::new((0, 0).into());
        memory.data[0][STRIDE] = MemoryCell::new(Felt252::from_raw([1 << 59 | 42, 0, 0, 0]).into());
        let hash = HashBuiltinRunner::new(None, true);
        assert_eq!(
            hash.verify_batches(&memory.data[0], |_, _| unreachable!())
                .unwrap(),
            0
        );
        compare_serial::<false>(&memory, hash);
    }

    #[test]
    fn batch_preserves_verified_prefix_and_serial_tail() {
        let mut memory = Memory::new();
        let instance = [
            MemoryCell::new(Felt252::ONE.into()),
            MemoryCell::new(Felt252::TWO.into()),
            MemoryCell::NONE,
        ];
        memory.data.push(instance.repeat(BATCH_SIZE + 2));
        memory.data[0][BATCH_SIZE * STRIDE + OUTPUT] = MemoryCell::new((0, 0).into());
        compare_serial::<true>(&memory, HashBuiltinRunner::new(None, true));
        let hash = HashBuiltinRunner::new(None, true);
        let mut checked = Vec::new();
        let handled = hash
            .verify_batches(&memory.data[0], |offset, _| {
                checked.push(offset);
                Ok(())
            })
            .unwrap();
        assert_eq!(handled, BATCH_SIZE);
        assert!(checked
            .into_iter()
            .eq((OUTPUT..BATCH_SIZE * STRIDE).step_by(STRIDE)));
        assert_eq!(
            hash.verify_batches(&memory.data[0], |_, _| unreachable!())
                .unwrap(),
            BATCH_SIZE
        );
    }

    #[test]
    fn repeated_input_pairs_verify_each_instance_and_preserve_input_order() {
        let pairs = [(17u32, 29u32), (17, 29), (29, 17), (17, 29)];
        let mut memory = Memory::new();
        memory.data.push(Vec::new());
        let builtin = HashBuiltinRunner::new(Some(10), true);
        let mut verified = Vec::new();
        for (i, (a, b)) in pairs.into_iter().enumerate() {
            let offset = i * CELLS_PER_HASH as usize;
            let (a, b) = (Felt252::from(a), Felt252::from(b));
            memory.insert((0, offset).into(), a).unwrap();
            memory.insert((0, offset + 1).into(), b).unwrap();
            let output: Relocatable = (0, offset + 2).into();
            let expected = starknet_types_core::hash::Pedersen::hash(&a, &b);
            assert_eq!(
                builtin.deduce_memory_cell(output, &memory),
                Ok(Some(expected.into()))
            );
            assert_eq!(builtin.deduce_memory_cell(output, &memory), Ok(None));
            verified.push(output);
        }
        assert_eq!(
            builtin.get_additional_data(),
            BuiltinAdditionalData::Hash(verified)
        );
    }

    #[test]
    fn get_used_instances() {
        let builtin = HashBuiltinRunner::new(Some(10), true);

        let mut vm = vm!();
        vm.segments.segment_used_sizes = Some(vec![1]);

        assert_eq!(builtin.get_used_instances(&vm.segments), Ok(1));
    }

    #[test]
    fn final_stack() {
        let mut builtin: BuiltinRunner = HashBuiltinRunner::new(Some(10), true).into();

        let mut vm = vm!();

        vm.segments = segments![
            ((0, 0), (0, 0)),
            ((0, 1), (0, 1)),
            ((2, 0), (0, 0)),
            ((2, 1), (0, 0))
        ];

        vm.segments.segment_used_sizes = Some(vec![0]);

        let pointer = Relocatable::from((2, 2));

        assert_eq!(
            builtin.final_stack(&vm.segments, pointer).unwrap(),
            Relocatable::from((2, 1))
        );
    }

    #[test]
    fn final_stack_error_stop_pointer() {
        let mut builtin: BuiltinRunner = HashBuiltinRunner::new(Some(10), true).into();

        let mut vm = vm!();

        vm.segments = segments![
            ((0, 0), (0, 0)),
            ((0, 1), (0, 1)),
            ((2, 0), (0, 0)),
            ((2, 1), (0, 0))
        ];

        vm.segments.segment_used_sizes = Some(vec![999]);

        let pointer = Relocatable::from((2, 2));

        assert_eq!(
            builtin.final_stack(&vm.segments, pointer),
            Err(RunnerError::InvalidStopPointer(Box::new((
                BuiltinName::pedersen,
                relocatable!(0, 999),
                relocatable!(0, 0)
            ))))
        );
    }

    #[test]
    fn final_stack_error_when_not_included() {
        let mut builtin: BuiltinRunner = HashBuiltinRunner::new(Some(10), false).into();

        let mut vm = vm!();

        vm.segments = segments![
            ((0, 0), (0, 0)),
            ((0, 1), (0, 1)),
            ((2, 0), (0, 0)),
            ((2, 1), (0, 0))
        ];

        vm.segments.segment_used_sizes = Some(vec![0]);

        let pointer = Relocatable::from((2, 2));

        assert_eq!(
            builtin.final_stack(&vm.segments, pointer).unwrap(),
            Relocatable::from((2, 2))
        );
    }

    #[test]
    fn final_stack_error_non_relocatable() {
        let mut builtin: BuiltinRunner = HashBuiltinRunner::new(Some(10), true).into();

        let mut vm = vm!();

        vm.segments = segments![
            ((0, 0), (0, 0)),
            ((0, 1), (0, 1)),
            ((2, 0), (0, 0)),
            ((2, 1), 2)
        ];

        vm.segments.segment_used_sizes = Some(vec![0]);

        let pointer = Relocatable::from((2, 2));

        assert_eq!(
            builtin.final_stack(&vm.segments, pointer),
            Err(RunnerError::NoStopPointer(Box::new(BuiltinName::pedersen)))
        );
    }

    #[test]
    fn get_used_cells_and_allocated_size_test() {
        let builtin: BuiltinRunner = HashBuiltinRunner::new(Some(10), true).into();

        let program = program!(
            builtins = vec![BuiltinName::ec_op],
            data = vec_data!(
                (4612671182993129469_i64),
                (5189976364521848832_i64),
                (18446744073709551615_i128),
                (5199546496550207487_i64),
                (4612389712311386111_i64),
                (5198983563776393216_i64),
                (2),
                (2345108766317314046_i64),
                (5191102247248822272_i64),
                (5189976364521848832_i64),
                (7),
                (1226245742482522112_i64),
                ((
                    "3618502788666131213697322783095070105623107215331596699973092056135872020470",
                    10
                )),
                (2345108766317314046_i64)
            ),
            main = Some(8),
        );

        let mut cairo_runner = cairo_runner!(program);

        cairo_runner.vm.segments.segment_used_sizes = Some(vec![0]);

        let mut hint_processor = BuiltinHintProcessor::new_empty();

        let address = cairo_runner.initialize(false).unwrap();

        cairo_runner
            .run_until_pc(address, &mut hint_processor)
            .unwrap();

        assert_eq!(
            builtin.get_used_cells_and_allocated_size(&cairo_runner.vm),
            Ok((0, 3))
        );
    }

    #[test]
    fn get_allocated_memory_units() {
        let builtin: BuiltinRunner = HashBuiltinRunner::new(Some(10), true).into();

        let program = program!(
            builtins = vec![BuiltinName::ec_op],
            data = vec_data!(
                (4612671182993129469_i64),
                (5189976364521848832_i64),
                (18446744073709551615_i128),
                (5199546496550207487_i64),
                (4612389712311386111_i64),
                (5198983563776393216_i64),
                (2),
                (2345108766317314046_i64),
                (5191102247248822272_i64),
                (5189976364521848832_i64),
                (7),
                (1226245742482522112_i64),
                ((
                    "3618502788666131213697322783095070105623107215331596699973092056135872020470",
                    10
                )),
                (2345108766317314046_i64)
            ),
            main = Some(8),
        );

        let mut cairo_runner = cairo_runner!(program);

        let mut hint_processor = BuiltinHintProcessor::new_empty();

        let address = cairo_runner.initialize(false).unwrap();

        cairo_runner
            .run_until_pc(address, &mut hint_processor)
            .unwrap();

        assert_eq!(builtin.get_allocated_memory_units(&cairo_runner.vm), Ok(3));
    }

    #[test]
    fn deduce_memory_cell_pedersen_for_preset_memory_valid() {
        let memory = memory![((0, 3), 32), ((0, 4), 72), ((0, 5), 0)];
        let builtin = HashBuiltinRunner::new(Some(8), true);

        let result = builtin.deduce_memory_cell(Relocatable::from((0, 5)), &memory);
        assert_eq!(
            result,
            Ok(Some(MaybeRelocatable::from(felt_hex!(
                "0x73b3ec210cccbb970f80c6826fb1c40ae9f487617696234ff147451405c339f"
            ))))
        );
        assert_eq!(
            builtin.verified_addresses.into_inner(),
            vec![false, false, false, false, false, true],
        );
    }

    #[test]
    fn deduce_memory_cell_pedersen_for_preset_memory_incorrect_offset() {
        let memory = memory![((0, 4), 32), ((0, 5), 72), ((0, 6), 0)];
        let builtin = HashBuiltinRunner::new(Some(8), true);
        let result = builtin.deduce_memory_cell(Relocatable::from((0, 6)), &memory);
        assert_eq!(result, Ok(None));
    }

    #[test]
    fn deduce_memory_cell_pedersen_for_preset_memory_no_values_to_hash() {
        let memory = memory![((0, 4), 72), ((0, 5), 0)];
        let builtin = HashBuiltinRunner::new(Some(8), true);
        let result = builtin.deduce_memory_cell(Relocatable::from((0, 5)), &memory);
        assert_eq!(result, Ok(None));
    }

    #[test]
    fn deduce_memory_cell_pedersen_for_preset_memory_already_computed() {
        let memory = memory![((0, 3), 32), ((0, 4), 72), ((0, 5), 0)];
        let mut builtin = HashBuiltinRunner::new(Some(8), true);
        builtin.verified_addresses = RefCell::new(vec![false, false, false, false, false, true]);
        let result = builtin.deduce_memory_cell(Relocatable::from((0, 5)), &memory);
        assert_eq!(result, Ok(None));
    }

    #[test]
    fn get_used_cells_missing_segment_used_sizes() {
        let builtin = BuiltinRunner::Hash(HashBuiltinRunner::new(Some(256), true));
        let vm = vm!();

        assert_eq!(
            builtin.get_used_cells(&vm.segments),
            Err(MemoryError::MissingSegmentUsedSizes)
        );
    }

    #[test]
    fn get_used_cells_empty() {
        let builtin = BuiltinRunner::Hash(HashBuiltinRunner::new(Some(256), true));
        let mut vm = vm!();

        vm.segments.segment_used_sizes = Some(vec![0]);
        assert_eq!(builtin.get_used_cells(&vm.segments), Ok(0));
    }

    #[test]
    fn get_used_cells() {
        let builtin = BuiltinRunner::Hash(HashBuiltinRunner::new(Some(256), true));
        let mut vm = vm!();

        vm.segments.segment_used_sizes = Some(vec![4]);
        assert_eq!(builtin.get_used_cells(&vm.segments), Ok(4));
    }

    #[test]
    fn get_additional_data() {
        let mut builtin = HashBuiltinRunner::new(Some(1), true);
        let verified_addresses = vec![Relocatable::from((0, 3)), Relocatable::from((0, 6))];
        builtin.verified_addresses =
            RefCell::new(vec![false, false, false, true, false, false, true]);
        assert_eq!(
            builtin.get_additional_data(),
            BuiltinAdditionalData::Hash(verified_addresses)
        )
    }

    #[test]
    fn get_and_extend_additional_data() {
        let mut builtin_a = HashBuiltinRunner::new(Some(1), true);
        builtin_a.verified_addresses =
            RefCell::new(vec![false, false, false, true, false, false, true]);
        let additional_data = builtin_a.get_additional_data();
        let mut builtin_b = HashBuiltinRunner::new(Some(1), true);
        builtin_b.extend_additional_data(&additional_data).unwrap();
        assert_eq!(builtin_a.verified_addresses, builtin_b.verified_addresses);
    }

    #[test]
    fn air_private_input_keeps_instance_indices_and_reads_relocated_integers() {
        let builtin = HashBuiltinRunner::new(Some(8), true);
        let mut memory = memory![
            ((0, 0), 3),
            ((0, 3), (0, 0)),
            ((0, 4), 5),
            ((0, 6), (-1, 4)),
            ((0, 7), 7),
            ((0, 9), 9)
        ];
        memory
            .add_relocation_rule((-1, 0).into(), 42.into())
            .unwrap();
        assert_eq!(
            builtin.air_private_input(&memory),
            vec![PrivateInput::Pair(PrivateInputPair {
                index: 2,
                x: 42.into(),
                y: 7.into(),
            })]
        );
    }

    #[test]
    fn get_air_private_input() {
        let builtin: BuiltinRunner = HashBuiltinRunner::new(None, true).into();

        let segments = segments![
            ((0, 0), 0),
            ((0, 1), 1),
            ((0, 2), 2),
            ((0, 3), 3),
            ((0, 4), 4),
            ((0, 5), 5),
            ((0, 6), 6),
            ((0, 7), 7),
            ((0, 8), 8),
            ((0, 9), 9)
        ];
        assert_eq!(
            builtin.air_private_input(&segments),
            (vec![
                PrivateInput::Pair(PrivateInputPair {
                    index: 0,
                    x: 0.into(),
                    y: 1.into()
                }),
                PrivateInput::Pair(PrivateInputPair {
                    index: 1,
                    x: 3.into(),
                    y: 4.into()
                }),
                PrivateInput::Pair(PrivateInputPair {
                    index: 2,
                    x: 6.into(),
                    y: 7.into()
                }),
            ]),
        );
    }
}
