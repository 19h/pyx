//! Requests through the reverse proxy to an upstream on this machine.
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use http::{Request, Response};
use http_body_util::BodyExt;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use pyx::middleware::{CompiledHeaders, default_security_headers};
use pyx::proxy::{ProxyConfig, ProxyRoute, ReverseProxy, Upstream};
use std::convert::Infallible;
use std::time::Duration;

fn proxy(c: &mut Criterion) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let mut group = c.benchmark_group("proxy");
    for size in [0, 10_000, 1_000_000] {
        let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let upstream = Upstream::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let body = bytes::Bytes::from(vec![b'x'; size]);
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let body = body.clone();
                let service = service_fn(move |_| {
                    let body = body.clone();
                    async { Ok::<_, Infallible>(Response::new(pyx::full_body(body))) }
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service),
                );
            }
        });

        let proxy = ReverseProxy::new(ProxyConfig {
            io_timeout: Duration::from_secs(10),
            max_body_size: 1_000_000,
        });
        let (proxy_headers, response_headers) = 
            (CompiledHeaders::default(), CompiledHeaders::from(&default_security_headers()));
        group.throughput(Throughput::Elements(1));
        group.bench_function(BenchmarkId::new("get", size), |b| {
            b.to_async(&runtime).iter(|| async {
                let request = Request::get("/path?query")
                    .header("host", "example.test")
                    .header("accept", "text/html")
                    .body(pyx::full_body(""))
                    .unwrap();
                let route = ProxyRoute {
                    upstream: &upstream,
                    preserve_host: false,
                    proxy_headers: &proxy_headers,
                    response_headers: &response_headers,
                    client_ip: [127, 0, 0, 1].into(),
                    client_scheme: "http",
                };
                let response = proxy.proxy(request, route).await.unwrap();
                assert_eq!(response.into_body().collect().await.unwrap().to_bytes().len(), size);
            })
        });
    }
}

criterion_group!(benches, proxy);
criterion_main!(benches);
