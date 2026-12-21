//! Which host answers, for every form of Host header on every listener.
mod common;
use common::*;

fn start() -> (Pyx, u16, u16, [Backend; 3]) {
    let (public, internal) = (free_port(), free_port());
    let backends = ["public", "internal", "v6"].map(Backend::ok);
    let host = |name: &str, port: u16, b: &Backend| {
        format!(
            "  \"{name}\":\n    listen: {{host: 127.0.0.1, port: {port}}}\n    \
             paths: {{\"/\": {{proxy.reverse.url: \"http://127.0.0.1:{}\"}}}}\n",
            b.port
        )
    };
    let yaml = format!(
        "hosts:\n{}{}{}",
        host(&format!("Public.test:{public}"), public, &backends[0]),
        host(&format!("internal.test:{internal}"), internal, &backends[1]),
        host(&format!("[::1]:{public}"), public, &backends[2]),
    );
    (Pyx::start(&yaml, &[public, internal]), public, internal, backends)
}

fn ask(port: u16, target: &str, host_lines: &str) -> (u16, String) {
    let request = format!("GET {target} HTTP/1.1\r\n{host_lines}Connection: close\r\n\r\n");
    let reply = parse_reply(&raw(port, request.as_bytes()));
    (reply.status, reply.text())
}

#[test]
fn hosts_answer_only_on_their_listener() {
    let (_p, public, internal, _b) = start();
    let ok = |body: &str| (200, body.to_string());
    for host in ["public.test", "PUBLIC.TEST", "public.test."] {
        for port in [String::new(), format!(":{public}"), format!(":{internal}"), ":80".into()] {
            let line = format!("Host: {host}{port}\r\n");
            assert_eq!(ask(public, "/", &line), ok("public"), "{line}");
            assert_eq!(ask(internal, "/", &line).0, 404, "{line}");
        }
    }
    for host in ["internal.test", &format!("internal.test:{internal}")] {
        let line = format!("Host: {host}\r\n");
        assert_eq!(ask(internal, "/", &line), ok("internal"));
        assert_eq!(ask(public, "/", &line).0, 404, "internal host reachable from outside");
    }
    for host in ["[::1]", &format!("[::1]:{public}")] {
        assert_eq!(ask(public, "/", &format!("Host: {host}\r\n")), ok("v6"), "{host}");
    }
}

#[test]
fn absolute_target_decides_over_host_header() {
    let (_p, public, _, _b) = start();
    let other = "Host: internal.test\r\n";
    assert_eq!(ask(public, "http://public.test/", other), (200, "public".into()));
    assert_eq!(ask(public, "http://internal.test/", "Host: public.test\r\n").0, 404);
}

#[test]
fn malformed_and_ambiguous_hosts_are_refused() {
    let (_p, public, internal, b) = start();
    for lines in [
        "",
        "Host:\r\n",
        "Host: public.test\r\nHost: internal.test\r\n",
        "Host: public.test\r\nHost: public.test\r\n",
        "Host: public.test, internal.test\r\n",
        "Host: public.test/../\r\n",
        "Host: public.test:99999\r\n",
        "Host: public.test:x\r\n",
        "Host: user@public.test\r\n",
        "Host: public.test@internal.test\r\n",
        "Host: [::1\r\n",
        "Host: ..\r\n",
        "Host: *\r\n",
        "Host: \u{fc}.test\r\n",
    ] {
        for port in [public, internal] {
            let (status, body) = ask(port, "/", lines);
            assert!([400, 404].contains(&status), "{lines:?} -> {status} {body}");
        }
    }
    assert!(b.iter().all(|b| b.requests().is_empty()));
}
