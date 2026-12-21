# pyx

A high-performance reverse proxy written in Rust, designed as a drop-in replacement for h2o with configuration compatibility.

## Features

- **Protocol Support**: HTTP/1.1, HTTP/2 (end-to-end via ALPN), HTTP/3 (QUIC), TLS 1.2/1.3
- **Reverse Proxy**: Connection pooling, header manipulation, X-Forwarded-* injection, streaming
- **TCP Proxy**: Layer 4 proxying with weighted load balancing and health checks
- **Static Files**: Directory listing, gzip pre-compression, range and conditional requests, HTML minification
- **TLS**: SNI-based certificate selection, wildcard certificates, session resumption, transparent upgrade
- **Load Balancing**: Weighted distribution, latency-aware routing, active health monitoring
- **Security**: HTTP Basic authentication, request body and connection limits, directory traversal protection

## Installation

```bash
cargo build --release
```

Binary will be at `target/release/pyx`. Building needs Rust 1.88 or newer and a C compiler.

## Usage

```
pyx [OPTIONS]
pyx menu <CONFIG>             Create or edit a configuration interactively
pyx service install <CONFIG>  Run pyx with this configuration as a systemd service
pyx service remove            Remove the systemd service

Options:
  -c, --config <CONFIG>       Configuration file [default: /etc/pyx/pyx.yaml]
  -l, --log-level <LEVEL>     Log level: trace, debug, info, warn, error [default: info]
      --json-logs             Enable JSON structured logging
  -t, --test                  Test configuration and exit
  -w, --workers <WORKERS>     Worker threads [default: auto-detect]
  -s, --serve <DIR>           Serve a directory, without a configuration
  -p, --port <PORT>           Port for --serve [default: 8080]
      --minify-html           Minify HTML for --serve
  -h, --help                  Print help
  -V, --version               Print version
```

## Configuration

pyx uses h2o-compatible YAML configuration. It refuses to start with invalid values. Settings
it does not know or support are ignored with a warning, so check the log after moving a
configuration from h2o. `pyx --test` checks a configuration without starting.

On SIGTERM or Ctrl-C, pyx stops accepting connections and waits up to 30 seconds for requests
in progress. A second signal ends it at once.

### systemd

```bash
sudo pyx service install /etc/pyx/pyx.yaml --user pyx
```

Without `--user` the service runs as root, with no capability except binding low ports. The
user must exist and be able to read the configuration, certificates and keys.

### Minimal Example

```yaml
hosts:
  "example.com:80":
    listen:
      host: 0.0.0.0
      port: 80
    paths:
      "/":
        proxy.reverse.url: "http://localhost:8080"
```

### Full Example

```yaml
# Global settings
num-threads: 4
pid-file: /var/run/pyx.pid

# Protocol settings
http2-enabled: ON
http2-idle-timeout: 180
http2-max-concurrent-streams: 256
http3-enabled: OFF

# Request limits
limit-request-body: 10485760

# Proxy defaults
proxy.preserve-host: ON
proxy.timeout.io: 30000

# Static file settings
file.send-gzip: ON

hosts:
  "example.com:443":
    listen:
      host: 0.0.0.0
      port: 443
      ssl:
        certificate-file: /etc/ssl/certs/example.pem
        key-file: /etc/ssl/private/example.key
        minimum-version: "TLSv1.2"

    paths:
      "/":
        proxy.reverse.url: "http://backend:8080"
        proxy.header.set:
          - "X-Site: example"

      "/static/":
        file.dir: /var/www/static
        file.index:
          - index.html
        expires: "7 days"

      "/api/":
        proxy.reverse.url: "http://api-backend:3000"
        proxy.preserve-host: OFF
        header.set:
          - "Cache-Control: no-store"
```

### TCP Proxy with Load Balancing

```yaml
hosts:
  "tcp.example.com:3306":
    listen:
      host: 0.0.0.0
      port: 3306
      type: tcp

    backends:
      - host: "db1.internal"
        port: 3306
        weight: 100
      - host: "db2.internal"
        port: 3306
        weight: 50

    health:
      interval: 5000
      timeout: 2000
      unhealthy-threshold: 3
      healthy-threshold: 3
      latency-aware: ON
```

### Header Manipulation

```yaml
# Set header (overwrite if exists)
header.set:
  - "X-Custom: value"

# Set only if header doesn't exist
header.setifempty:
  - "X-Powered-By: pyx"

# Append to existing header
header.merge:
  - "Cache-Control: public"

# Remove header
header.unset:
  - "Server"
  - "X-Powered-By"
```

These rules change responses. They can be global, per host or per path; the narrower scope wins.
To change the request sent to a backend, use these on a path:

```yaml
# Replace what the client sent
proxy.header.set:
  - "X-Site: example"

# Add to what the client sent
proxy.header.add:
  - "X-Tag: from-pyx"
```

pyx always sets `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` itself and
discards what clients send in them.

### Basic Authentication

```yaml
basic-auth:
  realm: "Internal"
  users:
    alice: "secret"
```

This works globally, per host and per path. The nearest setting applies alone; use
`enabled: OFF` to open a path below a protected host. Passwords are stored in plain text, so
keep the configuration file private, and only use authentication over TLS.

### HTML Minification

```yaml
minify:
  html: true
```

Global or per path. Applies to complete, uncompressed HTML responses of up to 5 MB.

### Configuration Reference

| Setting | Default | Description |
|---------|---------|-------------|
| `num-threads` | CPU count | Worker thread count |
| `pid-file` | (none) | PID file path |
| `limit-request-body` | 10485760 | Max request body size (bytes) |
| `max-connections` | 10000 | Max simultaneous client connections |
| `max-connections-per-ip` | 100 | Max HTTP connections per client address (0 = unlimited). Raise it behind a load balancer |
| `file.send-gzip` | OFF | Serve pre-compressed .gz files |
| `proxy.preserve-host` | OFF | Preserve Host header when proxying |
| `proxy.timeout.io` | 30000 | Longest time without progress when proxying (ms) |
| `http2-enabled` | ON | Enable HTTP/2 |
| `http2-idle-timeout` | 180 | Close HTTP/2 connections without new requests after (seconds) |
| `http2-max-concurrent-streams` | 256 | Max streams per connection |
| `http2-initial-stream-window` | 1048576 | HTTP/2 stream window size (bytes) |
| `http2-initial-connection-window` | 2097152 | HTTP/2 connection window size (bytes) |
| `http2-max-frame-size` | 16384 | HTTP/2 max frame size (bytes) |
| `http3-enabled` | OFF | Enable HTTP/3 (QUIC) |
| `http3-idle-timeout` | 30 | HTTP/3 idle timeout (seconds) |
| `http3-max-concurrent-streams` | 256 | HTTP/3 max streams per connection |

## Routing

Routes use longest-prefix matching. More specific paths take priority:

```yaml
paths:
  "/":           # Catch-all
  "/api":        # Matches /api, /api/users, /api/v1
  "/api/v2":     # Matches /api/v2, /api/v2/users (takes priority over /api)
  "/static/":    # Only matches paths starting with /static/
```

Path matching prevents false prefixes: `/api` does not match `/apikey`.

Paths are normalized before matching: `/%61pi`, `//api` and `/x/../api` are all `/api`. A host
is only served on the address in its `listen` setting, whatever port the client names.

## TLS

### Basic TLS

```yaml
listen:
  host: 0.0.0.0
  port: 443
  ssl:
    certificate-file: /path/to/cert.pem
    key-file: /path/to/key.pem
    minimum-version: TLSv1.3   # Default: TLSv1.2
```

The version is agreed on before the host is known, so hosts on one address share the strictest
`minimum-version`.

### SNI with Multiple Certificates

Configure multiple hosts on the same port. pyx selects certificates based on SNI:

```yaml
hosts:
  "site-a.com:443":
    listen:
      port: 443
      ssl:
        certificate-file: /certs/site-a.pem
        key-file: /keys/site-a.key
    paths:
      "/":
        proxy.reverse.url: "http://backend-a:8080"

  "site-b.com:443":
    listen:
      port: 443
      ssl:
        certificate-file: /certs/site-b.pem
        key-file: /keys/site-b.key
    paths:
      "/":
        proxy.reverse.url: "http://backend-b:8080"
```

Clients that name no known host are refused, so that they cannot find out which hosts exist.
Set `sni-fallback: ON` in the `ssl` block of one host to give them its certificate instead.

### Automatic Let's Encrypt Certificates

Enable ACME globally, then opt in per TLS host with `ssl.letsencrypt: ON`.
pyx serves HTTP-01 challenges internally from `/.well-known/acme-challenge/`,
stores certificates under `cache-dir`, loads cached certificates on startup,
and renews them before expiry.

```yaml
letsencrypt:
  enabled: ON
  contact:
    - mailto:admin@example.com
  cache-dir: /var/lib/pyx/letsencrypt
  terms-of-service-agreed: ON
  staging: OFF
  renew-before-days: 30
  check-interval-seconds: 43200

hosts:
  "example.com:80":
    listen:
      port: 80
    paths:
      "/":
        redirect: "https://example.com/"

  "example.com:443":
    listen:
      port: 443
      ssl:
        letsencrypt: ON
    paths:
      "/":
        proxy.reverse.url: "http://backend:8080"
```

`certificate-file` and `key-file` can choose other places for the files; by default they are
`cache-dir/live/<domain>/fullchain.pem` and `privkey.pem`. An existing certificate that did not
come from Let's Encrypt is never overwritten. If provisioning fails, pyx logs the error, keeps
running with the certificate it has, and tries again after 10 minutes, then at growing
intervals. If `/var/lib/styx/letsencrypt` exists from an older version, it stays the default
`cache-dir`.

### Transparent TLS Upgrade (TCP Proxy)

Accept both plain and TLS connections on the same port for TCP proxy:

```yaml
hosts:
  "tcp.example.com:8080":
    listen:
      host: 0.0.0.0
      port: 8080
      type: tcp
    tls:
      certificate-file: /path/to/cert.pem
      key-file: /path/to/key.pem
      transparent-upgrade: ON
    backends:
      - host: "backend.internal"
        port: 8080
```

## Static File Serving

```yaml
paths:
  "/static/":
    file.dir: /var/www/static
    file.index:
      - index.html
      - index.htm
    file.dirlisting: ON
    expires: "30 days"
```

Features:
- Automatic MIME type detection
- Serves `.gz` files when `Accept-Encoding: gzip` is present
- Conditional requests (ETag, Last-Modified)
- Range request support (partial content)
- Directory traversal protection, also through symbolic links
- Files and directories starting with a dot are not served, except `.well-known`

## Health Checks

For TCP proxy backends:

```yaml
health:
  interval: 5000          # Check every 5 seconds
  timeout: 2000           # 2 second timeout per check
  unhealthy-threshold: 3  # 3 failures to mark unhealthy
  healthy-threshold: 3    # 3 successes to mark healthy
  latency-aware: ON       # Route less traffic to slow backends
  sigma-threshold: 2.0    # Latency std deviation threshold
```

## Development

```bash
# Build
cargo build                    # Debug
cargo build --release          # Release

# Test
cargo test                     # All tests
cargo test --lib               # Unit tests
cargo test --test proxy        # One of the end-to-end suites in tests/
PYX_BIN=target/release/pyx cargo test   # End-to-end suites against a release build
cargo +nightly fuzz run request_path    # Fuzzing; other targets are in fuzz/

# Lint
cargo clippy
cargo fmt

# Benchmark
cargo bench
cargo bench --bench routing
cargo bench --bench proxy
```

## License

MIT, see the LICENSE file.
