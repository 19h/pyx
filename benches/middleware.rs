//! Header rules and authentication.
use criterion::{Criterion, criterion_group, criterion_main};
use http::{HeaderMap, Response};
use pyx::config::{HeaderRules, ResolvedBasicAuth};
use pyx::middleware::*;
use std::hint::black_box;

fn rules(count: usize) -> HeaderRules {
    let list = |kind: &str| (0..count).map(|i| (format!("X-{kind}-{i}"), "value".into())).collect();
    HeaderRules {
        set: list("Set"),
        set_if_empty: list("Empty"),
        merge: list("Merge"),
        unset: (0..count).map(|i| format!("X-Unset-{i}")).collect(),
    }
}

fn headers(c: &mut Criterion) {
    let mut group = c.benchmark_group("headers");
    let response = || {
        let mut response = Response::new(());
        for name in ["server", "x-powered-by", "x-unset-0", "x-merge-0", "content-type"] {
            response.headers_mut().insert(name, "text/html".parse().unwrap());
        }
        response
    };
    for (name, rules) in [
        ("defaults", default_security_headers()),
        ("defaults_and_5_rules", default_security_headers().merge_with(&rules(5))),
    ] {
        group.bench_function(name, |b| {
            b.iter_batched_ref(
                response,
                |response| apply_response_headers(response, black_box(&rules)),
                criterion::BatchSize::SmallInput,
            )
        });
    }
    // Done for every request
    let (global, route) = (default_security_headers(), rules(5));
    group.bench_function("merge_scopes", |b| b.iter(|| black_box(&global).merge_with(&route)));
}

fn auth(c: &mut Criterion) {
    let auth = ResolvedBasicAuth {
        realm: "pyx".into(),
        users: (0..100).map(|i| (format!("user{i}"), "password".into())).collect(),
    };
    let mut headers = HeaderMap::new();
    headers.insert("authorization", "Basic dXNlcjk5OnBhc3N3b3Jk".parse().unwrap());
    assert!(is_basic_auth_authorized(&headers, &auth));
    c.bench_function("basic_auth", |b| b.iter(|| is_basic_auth_authorized(black_box(&headers), &auth)));
}

criterion_group!(benches, headers, auth);
criterion_main!(benches);
