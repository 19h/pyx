#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&str, u64)| pyx::fuzzing::fuzz_range(input.0, input.1));
