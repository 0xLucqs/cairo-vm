use cairo_vm::{
    cairo_run::Cairo0RunConfig,
    hint_processor::builtin_hint_processor::builtin_hint_processor_definition::BuiltinHintProcessor,
    types::{layout_name::LayoutName, program::Program, relocatable::MaybeRelocatable},
    vm::{
        runners::cairo_runner::CairoRunner,
        vm_core::{VirtualMachine, VirtualMachineConfig},
    },
    Felt252,
};
use criterion::{black_box, criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use mimalloc::MiMalloc;
use std::time::Duration;

#[global_allocator]
static ALLOC: MiMalloc = MiMalloc;

fn execution(c: &mut Criterion) {
    let mut group = c.benchmark_group("execution");
    group.sample_size(10);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));

    for (name, bytes) in [
        (
            "fibonacci",
            include_bytes!("../cairo_programs/benchmarks/big_fibonacci.json").as_slice(),
        ),
        (
            "memory",
            include_bytes!("../cairo_programs/benchmarks/memory_integration_benchmark.json")
                .as_slice(),
        ),
        (
            "dictionary",
            include_bytes!("../cairo_programs/benchmarks/dict_integration_benchmark.json")
                .as_slice(),
        ),
        (
            "poseidon",
            include_bytes!("../cairo_programs/benchmarks/poseidon_integration_benchmark.json")
                .as_slice(),
        ),
    ] {
        let program = Program::from_bytes(bytes, Some("main")).unwrap();
        for trace_enabled in [false, true] {
            let config = Cairo0RunConfig {
                layout: LayoutName::all_cairo,
                trace_enabled,
                ..Default::default()
            }
            .run_config()
            .unwrap();
            group.bench_with_input(
                BenchmarkId::new(name, if trace_enabled { "trace" } else { "no_trace" }),
                &trace_enabled,
                |b, _| {
                    // Keep parsing, initialization and destruction outside the timed execution.
                    b.iter_batched_ref(
                        || {
                            let mut runner = CairoRunner::new(&program, &config);
                            let end = runner.initialize(false).unwrap();
                            (runner, end, BuiltinHintProcessor::new_empty())
                        },
                        |(runner, end, hints)| {
                            runner.run_until_pc(black_box(*end), hints).unwrap();
                            black_box(runner.vm.get_pc());
                        },
                        BatchSize::PerIteration,
                    );
                },
            );
        }
    }
    group.finish();
}

fn external_execution(c: &mut Criterion) {
    let program = Program::from_bytes(
        include_bytes!("../cairo_programs/benchmarks/big_fibonacci.json"),
        Some("main"),
    )
    .unwrap();
    let data: Vec<_> = program.iter_data().cloned().collect();
    let mut group = c.benchmark_group("external_execution");
    group.sample_size(10);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));
    for trace_enabled in [false, true] {
        let config = Cairo0RunConfig {
            layout: LayoutName::all_cairo,
            trace_enabled,
            ..Default::default()
        }
        .run_config()
        .unwrap();
        group.bench_function(if trace_enabled { "trace" } else { "no_trace" }, |b| {
            b.iter_batched_ref(
                || {
                    let mut runner = CairoRunner::new(&program, &config);
                    let end = runner.initialize(false).unwrap();
                    let entrypoint = runner.vm.get_pc().offset;
                    let code = runner.vm.add_memory_segment();
                    runner.vm.load_data(code, &data).unwrap();
                    runner.vm.set_pc((code + entrypoint).unwrap());
                    (runner, end, BuiltinHintProcessor::new_empty())
                },
                |(runner, end, hints)| {
                    runner.run_until_pc(black_box(*end), hints).unwrap();
                    black_box(runner.vm.get_pc());
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

fn blake2s(c: &mut Criterion) {
    const STEPS: usize = 1_000;
    const BLAKE: u128 = 0x800b7ffd7ffc7ffb;
    const BLAKE_FINALIZE: u128 = 0x1000b7ffd7ffc7ffb;
    let mut group = c.benchmark_group("blake2s");
    group.sample_size(10);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));
    for (name, instruction) in [("compress", BLAKE), ("finalize", BLAKE_FINALIZE)] {
        group.bench_function(name, |b| {
            b.iter_batched_ref(
                || {
                    let mut vm = VirtualMachine::new(&VirtualMachineConfig::default());
                    let program = vm.add_memory_segment();
                    let execution = vm.add_memory_segment();
                    let state = vm.add_memory_segment();
                    let message = vm.add_memory_segment();
                    let output = vm.add_memory_segment();
                    vm.load_data(program, &[Felt252::from(instruction).into()])
                        .unwrap();
                    vm.load_data(state, &[0u32; 8].map(MaybeRelocatable::from))
                        .unwrap();
                    vm.load_data(message, &[0u32; 16].map(MaybeRelocatable::from))
                        .unwrap();
                    let mut stack = vec![64u32.into(), state.into(), message.into()];
                    stack.extend(
                        (0..STEPS).map(|i| MaybeRelocatable::from((output + i * 8).unwrap())),
                    );
                    vm.load_data(execution, &stack).unwrap();
                    vm.set_fp(5);
                    vm
                },
                |vm| {
                    for i in 0..STEPS {
                        vm.set_pc((0, 0).into());
                        vm.set_ap(3 + i);
                        vm.step_instruction().unwrap();
                    }
                    black_box(vm.get_pc());
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, execution, external_execution, blake2s);
criterion_main!(benches);
