#![no_main]
use libfuzzer_sys::fuzz_target;
use http::{Method, Response};
use http_body_util::BodyExt;
use pyx::minify::minify_html_response;

fuzz_target!(|html: &[u8]| {
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    runtime.block_on(async {
        let response = Response::builder()
            .header("content-type", "text/html")
            .header("content-length", html.len())
            .body(pyx::full_body(html.to_vec()))
            .unwrap();
        let response = minify_html_response(&Method::GET, response, None).await;
        let length = response.headers().get("content-length").map(|v| v.to_str().unwrap().to_string());
        let body = response.into_body().collect().await.unwrap().to_bytes();
        if let Some(length) = length {
            assert_eq!(length, body.len().to_string());
        }
    });
});
