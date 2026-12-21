//! Configuration: mistakes must stop startup with a useful message.
use pyx::config::{Config, ResolvedConfig};

fn resolve(yaml: &str) -> Result<ResolvedConfig, String> {
    let config: Config = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
    config.resolve().map_err(|e| e.to_string())
}

fn host(listen: &str, path: &str) -> String {
    format!("hosts:\n  \"a.test:80\":\n    listen: {listen}\n    paths: {{\"/\": {path}}}\n")
}

#[test]
fn mistakes_are_reported() {
    let ok = "{host: 127.0.0.1, port: 80}";
    let status = "{status: ON}";
    let tcp = |backends: &str| {
        format!("hosts:\n  \"db:1\":\n    listen: {{port: 1, type: tcp}}\n    backends: {backends}\n")
    };
    let global = |line: &str| format!("{line}\n{}", host(ok, status));
    for (yaml, message) in [
        (host("{host: example.com, port: 80}", status), "not an IP address"),
        (host("{host: 127.0.0.1, port: 99999}", status), "port"),
        (host("{host: 127.0.0.1}", status), "missing field `port`"),
        (host("{port: 80, type: udp}", status), "type"),
        (host("{port: 443, ssl: {}}", status), "requires certificate-file"),
        (host("{port: 443, ssl: {letsencrypt: true}}", status), "letsencrypt.enabled"),
        (host(ok, "{status: maybe}"), "invalid on/off value"),
        (host(ok, "{proxy.reverse.url: \"ftp://x/\"}"), "only http and https"),
        (host(ok, "{proxy.reverse.url: \"http://\"}"), "invalid upstream"),
        (host(ok, "{status: ON, expires: soon}"), "invalid expires"),
        (host(ok, status).replace("\"/\"", "\"private\""), "path must start with /"),
        (host(ok, status).replace("\"/\"", "\"/a/../b\""), "path must start with /"),
        (host(ok, "{status: ON, header.set: NoColon}"), "invalid header"),
        (host(ok, "{status: ON, header.unset: \"a b\"}"), "invalid header name"),
        (host(ok, "{proxy.reverse.url: \"http://x\", proxy.header.add: \"a b: c\"}"), "invalid header"),
        (host(ok, "{basic-auth: {users: {a: b}}}"), "basic-auth has no effect"),
        (host("{port: 443, ssl: {certificate-file: c, key-file: k, minimum-version: TLSv9}}", status), "minimum-version"),
        (global("max-connections: 0"), "max-connections"),
        (tcp("[]"), "no backends"),
        (tcp("[{host: \"\", port: 1}]"), "invalid backend"),
        (tcp("[{host: a, port: 1, weight: 4294967295}, {host: b, port: 1}]"), "weights"),
        (global("http2-max-frame-size: 1"), "http2-max-frame-size"),
        (global("http2-max-frame-size: 16777216"), "http2-max-frame-size"),
        (global("http2-initial-stream-window: 4294967295"), "window"),
        (global("http2-idle-timeout: 0"), "http2-idle-timeout"),
    ] {
        let error = resolve(&yaml).err().unwrap_or_else(|| panic!("accepted:\n{yaml}"));
        assert!(error.contains(message), "expected {message:?}, got {error:?} for\n{yaml}");
    }
}

#[test]
fn hosts_sharing_an_address_must_agree() {
    let two = |a: &str, b: &str| {
        format!(
            "hosts:\n  \"a.test\":\n    listen: {{port: 443{a}}}\n    paths: {{\"/\": {{status: ON}}}}\n  \
             \"b.test\":\n    listen: {{port: 443{b}}}\n    paths: {{\"/\": {{status: ON}}}}\n"
        )
    };
    let tls = ", ssl: {certificate-file: c, key-file: k}";
    let fallback = ", ssl: {certificate-file: c, key-file: k, sni-fallback: true}";
    for (a, b) in [("", tls), (tls, "")] {
        assert!(resolve(&two(a, b)).unwrap_err().contains("with and without ssl"));
    }
    assert_eq!(resolve(&two(tls, tls)).unwrap().listeners.len(), 1);
    // Settings of later hosts count too.
    assert!(resolve(&two(tls, fallback)).unwrap().listeners[0].tls_config.as_ref().unwrap().fallback_host.is_some());
    assert!(resolve(&two(tls, ", ssl: {}")).unwrap_err().contains("b.test"));
}

#[test]
fn accepted_spellings() {
    for value in ["ON", "on", "true", "yes", "1", "\"ON\"", "\"true\""] {
        assert!(resolve(&host("{port: 80}", &format!("{{status: {value}}}"))).is_ok(), "{value}");
    }
    for (h, want) in [("localhost", "127.0.0.1:80"), ("\"::1\"", "[::1]:80"), ("\"[::]\"", "[::]:80")] {
        let config = resolve(&host(&format!("{{host: {h}, port: 80}}"), "{status: ON}")).unwrap();
        assert_eq!(config.listeners[0].addr.to_string(), want);
    }
    assert!(resolve(&format!("num-threads: 0\n{}", host("{port: 80}", "{status: ON}"))).unwrap().num_threads > 0);
    let huge = resolve(&host("{port: 80}", "{status: ON, expires: \"18446744073709551615 years\"}"));
    assert_eq!(huge.unwrap().hosts["a.test:80"].routes[0].expires, Some(Some(u64::MAX)));
}

#[test]
fn readme_examples_load() {
    let readme = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md")).unwrap();
    let mut checked = 0;
    for block in readme.split("```yaml\n").skip(1) {
        let yaml = block.split("```").next().unwrap();
        if yaml.contains("hosts:") {
            resolve(yaml).unwrap_or_else(|e| panic!("{e}\n{yaml}"));
            checked += 1;
        }
    }
    assert!(checked > 0);
}

#[test]
fn settings_without_effect_are_reported() {
    let warnings = |yaml: &str| Config::parse(yaml).unwrap().1;
    let ok = host("{port: 80}", "{status: ON}");
    assert_eq!(warnings(&ok), Vec::<String>::new());
    assert_eq!(warnings("access-log: /dev/null\nuser: null\n"), Vec::<String>::new());
    for (yaml, want) in [
        (format!("file.send-gzipp: ON\n{ok}"), "unknown setting file.send-gzipp"),
        (host("{port: 80, hots: x}", "{status: ON}"), "unknown setting hosts.a.test:80.listen.hots"),
        (host("{port: 80}", "{status: ON, expire: 1}"), "unknown setting hosts.a.test:80.paths./.expire"),
        (format!("compress: ON\n{ok}"), "compress is not supported"),
        (format!("access-log: /var/log/x\n{ok}"), "access-log is not supported"),
        (host("{port: 80}", "{}"), "a.test:80/: path does nothing"),
        (host("{port: 443, ssl: {dh-file: x}}", "{status: ON}"), "ssl.dh-file"),
    ] {
        let found = warnings(&yaml);
        assert!(found.len() == 1 && found[0].contains(want), "{found:?} for\n{yaml}");
    }
}

#[test]
fn yaml_merge_keys_work() {
    let yaml = "x-tls: &tls {port: 443, ssl: {certificate-file: c, key-file: k}}\nhosts:\n  \"a.test:443\":\n    \
                listen: {<<: *tls, host: 127.0.0.1}\n    paths: {\"/\": {status: ON}}\n";
    let (config, warnings) = Config::parse(yaml).unwrap();
    assert_eq!(warnings, Vec::<String>::new());
    let listener = &config.resolve().unwrap().listeners[0];
    assert_eq!(listener.addr.to_string(), "127.0.0.1:443");
    assert!(listener.tls_config.is_some());
}
