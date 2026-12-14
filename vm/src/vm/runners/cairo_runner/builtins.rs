//! Select builtin runners here so every mode uses the same constructors and
//! canonical layout order. Function runners follow the program's order instead.
use super::{BuiltinName, BuiltinRunner, CairoRunner, RunnerError, ORDERED_BUILTIN_LIST};
use crate::types::instance_definitions::builtins_instance_def::BuiltinsInstanceDef;
use crate::utils::is_subsequence;
use crate::vm::runners::builtin_runner::{
    BitwiseBuiltinRunner, EcOpBuiltinRunner, HashBuiltinRunner, KeccakBuiltinRunner,
    ModBuiltinRunner, OutputBuiltinRunner, PoseidonBuiltinRunner, RangeCheckBuiltinRunner,
    SegmentArenaBuiltinRunner, SignatureBuiltinRunner, RC_N_PARTS_96, RC_N_PARTS_STANDARD,
};
use std::collections::HashSet;

fn make_runner(
    layout: &BuiltinsInstanceDef,
    name: BuiltinName,
    included: bool,
) -> Option<BuiltinRunner> {
    Some(match name {
        BuiltinName::output => {
            return layout
                .output
                .then(|| OutputBuiltinRunner::new(included).into())
        }
        BuiltinName::pedersen => {
            HashBuiltinRunner::new(layout.pedersen.as_ref()?.ratio, included).into()
        }
        BuiltinName::range_check => {
            RangeCheckBuiltinRunner::<RC_N_PARTS_STANDARD>::new_with_low_ratio(
                layout.range_check.as_ref()?.ratio,
                included,
            )
            .into()
        }
        BuiltinName::ecdsa => {
            SignatureBuiltinRunner::new(layout.ecdsa.as_ref()?.ratio, included).into()
        }
        BuiltinName::bitwise => {
            BitwiseBuiltinRunner::new(layout.bitwise.as_ref()?.ratio, included).into()
        }
        BuiltinName::ec_op => EcOpBuiltinRunner::new(layout.ec_op.as_ref()?.ratio, included).into(),
        BuiltinName::keccak => {
            KeccakBuiltinRunner::new(layout.keccak.as_ref()?.ratio, included).into()
        }
        BuiltinName::poseidon => {
            PoseidonBuiltinRunner::new(layout.poseidon.as_ref()?.ratio, included).into()
        }
        BuiltinName::range_check96 => RangeCheckBuiltinRunner::<RC_N_PARTS_96>::new_with_low_ratio(
            layout.range_check96.as_ref()?.ratio,
            included,
        )
        .into(),
        BuiltinName::add_mod => {
            ModBuiltinRunner::new_add_mod(layout.add_mod.as_ref()?, included).into()
        }
        BuiltinName::mul_mod => {
            ModBuiltinRunner::new_mul_mod(layout.mul_mod.as_ref()?, included).into()
        }
        BuiltinName::segment_arena => SegmentArenaBuiltinRunner::new(included).into(),
    })
}

impl CairoRunner {
    /// Proof mode allocates all layout builtins. Only the program's builtins
    /// contribute to the initial stack in either mode.
    pub fn initialize_builtins(&mut self, allow_missing_builtins: bool) -> Result<(), RunnerError> {
        if !is_subsequence(&self.program.builtins, ORDERED_BUILTIN_LIST) {
            return Err(RunnerError::DisorderedBuiltins);
        }
        let mut missing = HashSet::new();
        for &name in ORDERED_BUILTIN_LIST {
            let included = self.program.builtins.contains(&name);
            if !included && !self.is_proof_mode() {
                continue;
            }
            if let Some(runner) = make_runner(&self.layout.builtins, name, included) {
                self.vm.builtin_runners.push(runner);
            } else if included && !allow_missing_builtins {
                missing.insert(name);
            }
        }
        if !missing.is_empty() {
            return Err(RunnerError::NoBuiltinForInstance(Box::new((
                missing,
                self.layout.name,
            ))));
        }
        Ok(())
    }

    pub(super) fn initialize_builtins_stwo(
        &mut self,
        allowed: &[BuiltinName],
    ) -> Result<(), RunnerError> {
        for name in [BuiltinName::ecdsa, BuiltinName::keccak] {
            if allowed.contains(&name) {
                return Err(RunnerError::UnsupportedStwoBuiltin(name));
            }
        }
        for &name in &self.program.builtins {
            if name != BuiltinName::segment_arena && !allowed.contains(&name) {
                return Err(RunnerError::UnsupportedStwoBuiltin(name));
            }
        }

        let layout = BuiltinsInstanceDef::with_ratios(None, None);
        for &name in ORDERED_BUILTIN_LIST {
            let included = self.program.builtins.contains(&name);
            if allowed.contains(&name) && (included || self.is_proof_mode()) {
                self.vm.builtin_runners.push(
                    make_runner(&layout, name, included)
                        .ok_or(RunnerError::UnsupportedStwoBuiltin(name))?,
                );
            }
        }
        Ok(())
    }

    /// Use the original CairoFunctionRunner ratios and preserve the caller's order.
    pub fn initialize_program_builtins(&mut self) -> Result<(), RunnerError> {
        const FUNCTION_RATIO: u32 = 1;
        const PEDERSEN_RATIO: u32 = 32;
        let layout = BuiltinsInstanceDef::with_ratios(Some(FUNCTION_RATIO), Some(PEDERSEN_RATIO));
        for &name in &self.program.builtins {
            self.vm.builtin_runners.push(
                make_runner(&layout, name, true).expect("function layout provides every builtin"),
            );
        }
        Ok(())
    }
}
