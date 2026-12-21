#![no_main]
use libfuzzer_sys::fuzz_target;
use pyx::config::Config;

fuzz_target!(|yaml: &str| {
    if let Ok((config, _)) = Config::parse(yaml) {
        if config.resolve().is_ok() {
            // What the menu writes must load again.
            let saved = serde_yaml::to_string(&config).unwrap();
            let (again, _) = Config::parse(&saved).unwrap_or_else(|e| panic!("{e}\n{saved}"));
            again.resolve().unwrap_or_else(|e| panic!("{e}\n{saved}"));
        }
    }
});
