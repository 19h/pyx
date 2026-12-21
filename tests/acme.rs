//! Certificate provisioning against a mock ACME server.
mod common;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use common::*;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Just enough of RFC 8555 to issue one certificate per order. Signatures are not checked.
struct MockCa {
    port: u16,
    accounts: Arc<Mutex<usize>>,
    issued: Arc<Mutex<Vec<Vec<u8>>>>,
}

#[derive(Default)]
struct Order {
    name: String,
    validated: bool,
    cert: Option<String>,
}

fn mock_ca(dir: &std::path::Path, http_port: u16) -> MockCa {
    let (c, k, _) = cert(dir, "ca", &["localhost"]);
    let (chain, key) = pyx::tls::load_cert_files(&c, &k).unwrap();
    let tls = pyx::tls::server_config_builder().unwrap().with_single_cert(chain, key).unwrap();
    let tls = Arc::new(tls);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let ca = MockCa { port, accounts: Default::default(), issued: Default::default() };
    let (accounts, issued) = (ca.accounts.clone(), ca.issued.clone());
    let order = Arc::new(Mutex::new(Order::default()));
    std::thread::spawn(move || {
        for mut tcp in listener.incoming().flatten() {
            let (tls, order) = (tls.clone(), order.clone());
            let (accounts, issued) = (accounts.clone(), issued.clone());
            std::thread::spawn(move || {
                let mut conn = rustls::ServerConnection::new(tls).unwrap();
                let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
                while let Some((target, body)) = read(&mut stream) {
                    let url = |path: &str| format!("https://localhost:{port}{path}");
                    let payload = || -> Value {
                        let jws: Value = serde_json::from_slice(&body).unwrap();
                        let payload = B64.decode(jws["payload"].as_str().unwrap()).unwrap();
                        serde_json::from_slice(&payload).unwrap_or_default()
                    };
                    let mut order = order.lock().unwrap();
                    let (status, location, reply) = match target.as_str() {
                        "/dir" => (200, "", json!({
                            "newNonce": url("/nonce"), "newAccount": url("/account"),
                            "newOrder": url("/new-order"), "revokeCert": url("/x"), "keyChange": url("/x"),
                        })),
                        "/nonce" => (200, "", Value::Null),
                        "/account" => {
                            *accounts.lock().unwrap() += 1;
                            (201, "/account/1", json!({"status": "valid"}))
                        }
                        "/new-order" => {
                            let name = payload()["identifiers"][0]["value"].as_str().unwrap().to_string();
                            *order = Order { name, ..Default::default() };
                            (201, "/order", Value::Null)
                        }
                        "/challenge" => {
                            let path = "/.well-known/acme-challenge/tok-1";
                            let reply = request(http_port, "GET", path, &order.name, "", b"");
                            order.validated = reply.status == 200 && reply.text().starts_with("tok-1.");
                            (200, "", Value::Null)
                        }
                        "/finalize" => {
                            let csr = B64.decode(payload()["csr"].as_str().unwrap()).unwrap();
                            let csr = rcgen::CertificateSigningRequestParams::from_der(&csr.into()).unwrap();
                            let key = rcgen::KeyPair::generate().unwrap();
                            let issuer = rcgen::Issuer::new(rcgen::CertificateParams::default(), key);
                            let cert = csr.signed_by(&issuer).unwrap();
                            issued.lock().unwrap().push(cert.der().to_vec());
                            order.cert = Some(cert.pem());
                            (200, "", Value::Null)
                        }
                        "/order" | "/authz" | "/cert" => (200, "", Value::Null),
                        other => panic!("unexpected request {other}"),
                    };
                    let challenge = json!({
                        "type": "http-01", "url": url("/challenge"), "token": "tok-1",
                        "status": if order.validated { "valid" } else { "pending" },
                    });
                    let reply = match target.as_str() {
                        "/new-order" | "/order" | "/finalize" => {
                            let status = match (&order.cert, order.validated) {
                                (Some(_), _) => "valid",
                                (None, true) => "ready",
                                (None, false) => "pending",
                            };
                            let mut json = json!({
                                "status": status, "identifiers": [{"type": "dns", "value": order.name}],
                                "authorizations": [url("/authz")], "finalize": url("/finalize"),
                            });
                            if order.cert.is_some() {
                                json["certificate"] = url("/cert").into();
                            }
                            json.to_string()
                        }
                        "/authz" => json!({
                            "identifier": {"type": "dns", "value": order.name},
                            "status": if order.validated { "valid" } else { "pending" },
                            "challenges": [challenge],
                        })
                        .to_string(),
                        "/challenge" => challenge.to_string(),
                        "/cert" => order.cert.clone().unwrap(),
                        "/nonce" => String::new(),
                        _ => reply.to_string(),
                    };
                    let location = if location.is_empty() {
                        String::new()
                    } else {
                        format!("Location: {}\r\n", url(location))
                    };
                    write!(
                        stream,
                        "HTTP/1.1 {status} X\r\nReplay-Nonce: n\r\n{location}Content-Length: {}\r\n\r\n{reply}",
                        reply.len()
                    )
                    .unwrap();
                }
            });
        }
    });
    ca
}

fn read(stream: &mut impl Read) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut byte = [0];
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8(buf).unwrap().to_ascii_lowercase();
    let length = head.split("content-length: ").nth(1).map_or(0, |v| {
        v.split("\r\n").next().unwrap().parse().unwrap()
    });
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    Some((head.split(' ').nth(1)?.to_string(), body))
}

#[test]
fn issues_certificates_and_respects_existing_files() {
    let dir = tempfile::tempdir().unwrap();
    let (http, https) = (free_port(), free_port());
    let ca = mock_ca(dir.path(), http);
    let directory = format!("https://localhost:{}/dir", ca.port);

    // Left over from another CA, such as the staging environment
    let cache = dir.path().join("cache");
    let live = cache.join("live/a.test");
    std::fs::create_dir_all(&live).unwrap();
    let (c, k, _) = cert(dir.path(), "old", &["a.test"]);
    std::fs::copy(c, live.join("fullchain.pem")).unwrap();
    std::fs::copy(k, live.join("privkey.pem")).unwrap();
    std::fs::write(live.join("fullchain.pem.acme"), "https://other.test/dir").unwrap();
    let other_account = r#"{"id":"https://other.test/1","key_pkcs8":"AA","directory":"https://other.test/dir"}"#;
    std::fs::write(cache.join("account.json"), other_account).unwrap();
    // Supplied by the user
    let (own_cert, own_key, own_der) = cert(dir.path(), "own", &["b.test"]);

    let ssl = |extra: &str| format!("listen: {{host: 127.0.0.1, port: {https}, ssl: {{letsencrypt: ON{extra}}}}}");
    let paths = "    paths: {\"/\": {status: ON}}\n";
    let yaml = format!(
        "letsencrypt:\n  enabled: ON\n  terms-of-service-agreed: ON\n  cache-dir: {}\n  directory-url: {directory}\n\
         hosts:\n  \"a.test:{http}\":\n    listen: {{host: 127.0.0.1, port: {http}}}\n{paths}  \
         \"a.test:{https}\":\n    {}\n{paths}  \"b.test:{https}\":\n    {}\n{paths}",
        cache.display(),
        ssl(""),
        ssl(&format!(", certificate-file: {}, key-file: {}", own_cert.display(), own_key.display())),
    );
    let root = dir.path().join("ca.pem");
    let start = || Pyx::spawn_with(&yaml, &[("SSL_CERT_FILE", &root)]).wait_ready(&[http, https]);

    let pyx = start();
    let deadline = Instant::now() + IO_TIMEOUT;
    while !pyx.logs().contains("certificate ready for a.test") {
        assert!(Instant::now() < deadline, "no certificate");
        std::thread::sleep(Duration::from_millis(20));
    }
    let versions = rustls::DEFAULT_VERSIONS;
    let issued = ca.issued.lock().unwrap().clone();
    assert_eq!(issued.len(), 1, "b.test must keep its own certificate");
    assert_eq!(served_cert(https, "a.test", versions).as_ref(), Ok(&issued[0]));
    assert_eq!(served_cert(https, "b.test", versions).as_ref(), Ok(&own_der));
    assert!(pyx.logs().contains("will not be replaced"));
    let mode = std::fs::metadata(live.join("privkey.pem")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(std::fs::read_to_string(cache.join("account.json")).unwrap(), other_account);
    assert_eq!(get(http, "/.well-known/acme-challenge/tok-1").status, 404, "token must be gone");
    drop(pyx);

    // Nothing is due after a restart, and the stored certificate is used.
    let _pyx = start();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(served_cert(https, "a.test", versions).as_ref(), Ok(&issued[0]));
    assert_eq!((ca.issued.lock().unwrap().len(), *ca.accounts.lock().unwrap()), (1, 1));
}
