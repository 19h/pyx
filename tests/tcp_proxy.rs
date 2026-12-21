//! Layer 4 proxying.
mod common;
use common::*;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::{Duration, Instant};

fn start(backends: &str, health: &str) -> (Pyx, u16) {
    let port = free_port();
    let pyx = Pyx::start(
        &format!(
            "hosts:\n  \"tcp:{port}\":\n    listen: {{host: 127.0.0.1, port: {port}, type: tcp}}\n    \
             health: {{{health}}}\n    backends: [{backends}]\n"
        ),
        &[port],
    );
    (pyx, port)
}

/// Run `f` for every connection; returns the port.
fn backend(f: impl Fn(TcpStream) + Send + Sync + Clone + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let f = f.clone();
            std::thread::spawn(move || f(stream));
        }
    });
    port
}

fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect(addr(port)).unwrap();
    s.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    s
}

#[test]
fn dns_names_are_resolved() {
    let b = backend(|mut s| s.write_all(b"hello").unwrap());
    let (_p, port) = start(&format!("{{host: localhost, port: {b}}}"), "");
    assert_eq!(raw(port, b""), b"hello");
}

#[test]
fn half_close_still_delivers_the_reply() {
    let b = backend(|mut s| {
        let mut all = Vec::new();
        s.read_to_end(&mut all).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        s.write_all(&all).unwrap();
    });
    let (_p, port) = start(&format!("{{host: 127.0.0.1, port: {b}}}"), "");
    let data = vec![7u8; 3_000_000];
    let mut s = connect(port);
    s.write_all(&data).unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert!(out == data, "got {} bytes", out.len());
}

#[test]
fn idle_connections_are_closed() {
    let b = backend(|mut s| {
        let _ = s.read(&mut [0; 8]);
    });
    let (_p, port) = start(&format!("{{host: 127.0.0.1, port: {b}}}"), "io-timeout: 300");
    let begin = Instant::now();
    assert_eq!(connect(port).read(&mut [0; 8]).unwrap_or(0), 0);
    let took = begin.elapsed();
    assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(3), "{took:?}");
}

#[test]
fn a_dead_backend_is_taken_out_and_put_back() {
    let good = backend(|mut s| {
        let _ = s.write_all(b"good");
    });
    let dead = free_port();
    let (_p, port) = start(
        &format!("{{host: 127.0.0.1, port: {good}}}, {{host: 127.0.0.1, port: {dead}, weight: 1000}}"),
        "interval: 50, unhealthy-threshold: 1, healthy-threshold: 1",
    );
    let wait_for = |want: &[u8]| {
        let deadline = Instant::now() + IO_TIMEOUT;
        while raw(port, b"") != want {
            assert!(Instant::now() < deadline, "never answered {want:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait_for(b"good");
    std::thread::sleep(Duration::from_millis(200));
    for _ in 0..20 {
        assert_eq!(raw(port, b""), b"good");
    }
    let revived = TcpListener::bind(addr(dead)).unwrap();
    std::thread::spawn(move || {
        for mut s in revived.incoming().flatten() {
            let _ = s.write_all(b"back");
        }
    });
    wait_for(b"back");
}
