//! Path normalisation and route lookup.
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use pyx::config::{Config, ResolvedConfig};
use pyx::request_path::normalize;
use pyx::routing::Router;
use std::hint::black_box;

fn config(hosts: usize, paths: usize) -> ResolvedConfig {
    let mut yaml = String::from("hosts:\n");
    for h in 0..hosts {
        yaml += &format!("  \"h{h}.test:80\":\n    listen: {{port: 80}}\n    paths:\n      \"/\": {{status: ON}}\n");
        for p in 0..paths {
            yaml += &format!("      \"/p{p}/api\": {{status: ON}}\n");
        }
    }
    Config::parse(&yaml).unwrap().0.resolve().unwrap()
}

fn normalization(c: &mut Criterion) {
    let mut group = c.benchmark_group("normalize");
    for (name, path) in [
        ("plain", "/index.php/Main_Page"),
        ("encoded", "/a%20b/%7Euser/c%2Bd"),
        ("dots", "/a/b/../c/./d//e"),
        ("deep", &"/segment".repeat(100)),
    ] {
        group.bench_with_input(BenchmarkId::from_parameter(name), path, |b, path| {
            b.iter(|| normalize(black_box(path)))
        });
    }
}

fn lookup(c: &mut Criterion) {
    let mut group = c.benchmark_group("route");
    for (hosts, paths) in [(1, 1), (10, 10), (1000, 10), (1, 1000)] {
        let config = config(hosts, paths);
        let router = Router::new(&config.hosts);
        let listener = config.listeners[0].addr;
        let host = format!("h{}.test", hosts - 1);
        let last = format!("/p{}/api/users", paths - 1);
        let id = format!("{hosts}_hosts_{paths}_paths");
        assert!(router.route(listener, &host, &last).is_some());
        group.bench_function(BenchmarkId::new("last_path", &id), |b| {
            b.iter(|| router.route(listener, black_box(&host), black_box(&last)))
        });
        group.bench_function(BenchmarkId::new("fallback", &id), |b| {
            b.iter(|| router.route(listener, black_box(&host), black_box("/other")))
        });
        group.bench_function(BenchmarkId::new("unknown_host", &id), |b| {
            b.iter(|| router.route(listener, black_box("x.test"), black_box("/")))
        });
    }
}

criterion_group!(benches, normalization, lookup);
criterion_main!(benches);
