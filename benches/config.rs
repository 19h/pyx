//! Loading a configuration, as at startup.
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use pyx::config::Config;
use std::hint::black_box;

fn yaml(hosts: usize) -> String {
    let mut yaml = String::from("header.set: [\"X-A: b\", \"X-C: d\"]\nhosts:\n");
    for h in 0..hosts {
        yaml += &format!(
            "  \"h{h}.test:80\":\n    listen: {{port: 80}}\n    paths:\n      \
             \"/\": {{proxy.reverse.url: \"http://127.0.0.1:8080\", header.set: \"X-E: f\"}}\n      \
             \"/static/\": {{file.dir: /srv, expires: \"7 days\"}}\n"
        );
    }
    yaml
}

fn load(c: &mut Criterion) {
    let mut group = c.benchmark_group("config");
    for hosts in [1, 100] {
        let yaml = yaml(hosts);
        group.bench_with_input(BenchmarkId::new("parse", hosts), &yaml, |b, yaml| {
            b.iter(|| Config::parse(black_box(yaml)).unwrap())
        });
        let config = Config::parse(&yaml).unwrap().0;
        group.bench_function(BenchmarkId::new("resolve", hosts), |b| {
            b.iter(|| black_box(&config).resolve().unwrap())
        });
    }
}

criterion_group!(benches, load);
criterion_main!(benches);
