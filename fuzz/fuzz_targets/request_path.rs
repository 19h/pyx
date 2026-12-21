#![no_main]
use libfuzzer_sys::fuzz_target;
use pyx::request_path::normalize;

fuzz_target!(|path: &str| {
    if let Ok(normal) = normalize(path) {
        assert_eq!(normalize(&normal).as_ref(), Ok(&normal), "not stable");
        assert!(normal.starts_with('/'));
        assert!(!normal.split('/').any(|s| s == "." || s == ".."), "{normal:?}");
    }
});
