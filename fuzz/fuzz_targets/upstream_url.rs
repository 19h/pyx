#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&str, &str, &str)| pyx::fuzzing::fuzz_upstream(input.0, input.1, input.2));
