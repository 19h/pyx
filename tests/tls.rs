//! TLS settings per listener.
mod common;
use common::*;
use rustls::version::{TLS12, TLS13};

fn start(dir: &std::path::Path, hosts: &[(&str, u16, &str)]) -> (Pyx, Vec<Vec<u8>>) {
    let mut yaml = String::from("hosts:\n");
    let mut certs = Vec::new();
    for (name, port, extra) in hosts {
        let (c, k, der) = cert(dir, name, &[name]);
        certs.push(der);
        yaml += &format!(
            "  \"{name}:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}, ssl: {{certificate-file: {}, \
             key-file: {}{extra}}}}}\n    paths: {{\"/\": {{status: ON}}}}\n",
            c.display(),
            k.display()
        );
    }
    let ports: Vec<u16> = hosts.iter().map(|h| h.1).collect();
    (Pyx::start(&yaml, &ports), certs)
}

#[test]
fn minimum_version_is_enforced_per_listener() {
    let dir = tempfile::tempdir().unwrap();
    let (new, old) = (free_port(), free_port());
    let (_p, _) = start(dir.path(), &[
        ("a.test", new, ", minimum-version: TLSv1.3"),
        ("b.test", old, ""),
    ]);
    assert!(served_cert(new, "a.test", &[&TLS12]).is_err());
    assert!(served_cert(new, "a.test", &[&TLS13]).is_ok());
    assert!(served_cert(old, "b.test", &[&TLS12]).is_ok());
    assert!(served_cert(old, "b.test", &[&TLS13]).is_ok());
}

#[test]
fn fallback_certificate_only_where_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let (open, strict) = (free_port(), free_port());
    let (_p, certs) = start(dir.path(), &[
        ("first.test", open, ""),
        ("default.test", open, ", sni-fallback: ON"),
        ("strict.test", strict, ""),
    ]);
    // Clients without SNI are the main reason for this setting.
    for unknown in ["127.0.0.1", "unknown.test"] {
        assert_eq!(served_cert(open, unknown, &[&TLS13]).as_ref(), Ok(&certs[1]), "{unknown}");
        assert!(served_cert(strict, unknown, &[&TLS13]).is_err(), "{unknown}");
    }
    assert_eq!(served_cert(open, "first.test", &[&TLS13]).as_ref(), Ok(&certs[0]));
}
