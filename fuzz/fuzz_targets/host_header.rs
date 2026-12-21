#![no_main]
use libfuzzer_sys::fuzz_target;
use http::{HeaderMap, HeaderValue, Uri};
use pyx::routing::request_host;

fuzz_target!(|input: (&str, &[u8], bool)| {
    let (uri, host, twice) = input;
    let Ok(uri) = uri.parse::<Uri>() else { return };
    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_bytes(host) {
        headers.append("host", value.clone());
        if twice {
            headers.append("host", value);
        }
    }
    let result = request_host(&uri, &headers);
    assert!(headers.len() < 2 && headers.get_all("host").iter().count() < 2 || result.is_err());
});
