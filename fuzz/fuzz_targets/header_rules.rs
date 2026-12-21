#![no_main]
use libfuzzer_sys::fuzz_target;
use http::{HeaderName, HeaderValue, Response};
use pyx::config::HeaderRules;
use pyx::middleware::{apply_request_headers, apply_response_headers};

fuzz_target!(|input: (Vec<(String, String)>, Vec<String>, Vec<(String, String)>)| {
    let (pairs, unset, present) = input;
    let rules = HeaderRules {
        set: pairs.clone(),
        set_if_empty: pairs.clone(),
        merge: pairs,
        unset,
    };
    let rules = rules.merge_with(&rules);
    let mut response = Response::new(());
    for (name, value) in &present {
        if let (Ok(name), Ok(value)) = (name.parse::<HeaderName>(), value.parse::<HeaderValue>()) {
            response.headers_mut().append(name, value);
        }
    }
    apply_response_headers(&mut response, &rules);
    apply_request_headers(response.headers_mut(), &rules);
});
