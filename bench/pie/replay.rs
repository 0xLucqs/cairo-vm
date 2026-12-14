//! Time secure PIE replay with the input already decoded. Build against each CLI's rlibs.
use cairo_vm::{
    cairo_run::{cairo_run_pie, Cairo0RunConfig},
    hint_processor::builtin_hint_processor::builtin_hint_processor_definition::BuiltinHintProcessor,
    types::layout_name::LayoutName,
    vm::runners::{cairo_pie::CairoPie, cairo_runner::RunResources},
};
use std::{env, path::Path, time::Instant};

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    let mut args = env::args().skip(1);
    let pie = CairoPie::read_zip_file(Path::new(&args.next().unwrap())).unwrap();
    let iterations: usize = args.next().unwrap().parse().unwrap();
    let steps = pie.execution_resources.n_steps;
    let config = Cairo0RunConfig {
        layout: LayoutName::all_cairo,
        secure_run: Some(true),
        ..Default::default()
    };
    let replay = || {
        let mut hints = BuiltinHintProcessor::new(Default::default(), RunResources::new(steps));
        let runner = cairo_run_pie(&pie, &config, &mut hints).unwrap();
        assert_eq!(runner.vm.get_current_step(), steps);
    };
    replay();
    let start = Instant::now();
    for _ in 0..iterations {
        replay();
    }
    println!("{}", start.elapsed().as_nanos() / iterations as u128);
}
