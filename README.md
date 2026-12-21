# pyx

pyx is a Rust reverse proxy for HTTP/1.1, HTTP/2, HTTP/3, and WebSockets.
The same process can terminate TLS, serve static files, and balance TCP connections
across healthy backends.

## Proxy a local application

Build from the repository root with Rust 1.88 or newer and a C compiler.

```sh
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
```

Save this as `local.yaml`. It binds to loopback, serves `./public`, and forwards
`/api` to an application on port 3000.

```yaml
hosts:
  "127.0.0.1:8080":
    listen: {host: 127.0.0.1, port: 8080}
    paths:
      "/health": {status: ON}
      "/api": {proxy.reverse.url: "http://127.0.0.1:3000"}
      "/": {file.dir: ./public}
```

Validate the configuration and start pyx in the foreground.

```sh
pyx --test -c local.yaml && pyx -c local.yaml
```

Check the routes from another terminal. If the app is offline, `/health` still
returns 200 and `/api/users` returns 502.

```sh
curl -fsS http://127.0.0.1:8080/health     # {"status":"ok"} from pyx
curl -i   http://127.0.0.1:8080/api/users  # GET /api/users on port 3000
curl -i   http://127.0.0.1:8080/           # ./public/index.html
```

For files alone, `pyx --serve ./public --port 8080` skips YAML. This mode binds to
**all IPv4 interfaces** and enables directory listings.

## HTTP routing

pyx selects a host on the receiving listener, then matches the longest path prefix
at a segment boundary. The `/api` route matches `/api/users`. A request for
`/apikey` falls through to `./public/apikey`.

- **Proxying** keeps the path prefix and query string. pyx pools HTTP and HTTPS
  connections and handles WebSocket upgrades automatically.
- **Host forwarding** uses the upstream `Host` by default. Set `proxy.preserve-host: ON`
  to send the original `Host` over HTTP/1.1. pyx replaces client-supplied
  `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host`.
- **Header rules** use `proxy.header.set` for requests and `header.set` for responses.
- **Static files** support ranges and conditional requests. Set `file.send-gzip: ON`
  globally to serve precompressed `.gz` files.
- **Basic authentication** uses the most specific `basic-auth` block (path, host,
  global). Use TLS and restrict config access because passwords are stored in plain text.

## HTTPS and HTTP/3

pyx supports TLS 1.2 and 1.3, selects certificates by SNI, and enables HTTP/2
by default. This example listens on all IPv4 interfaces. Allow TCP and UDP on
port 443 for HTTPS and HTTP/3.

```yaml
http3-enabled: ON
hosts:
  "app.example.com:443":
    listen:
      port: 443
      ssl:
        certificate-file: /etc/pyx/fullchain.pem
        key-file: /etc/pyx/privkey.pem
    paths:
      "/": {proxy.reverse.url: "http://127.0.0.1:3000"}
```

For Let's Encrypt issuance and renewal, replace the PEM settings under `ssl` with
`letsencrypt: ON` and add this top-level block after accepting the terms. Route
HTTP-01 challenges on port 80 to pyx and grant it write access to the cache.

```yaml
letsencrypt:
  enabled: ON
  terms-of-service-agreed: ON
  cache-dir: /var/lib/pyx/letsencrypt
```

## TCP load balancing

With both backends healthy, `db1` receives about twice as many new connections as `db2`.

```yaml
hosts:
  "db:5432":
    listen: {type: tcp, host: 127.0.0.1, port: 5432}
    backends:
      - {host: db1.internal, port: 5432, weight: 2}
      - {host: db2.internal, port: 5432, weight: 1}
    health: {interval: 5000, timeout: 2000}
```

pyx waits 5 seconds between rounds of TCP probes and allows 2 seconds per
connection attempt. Three consecutive failures remove a backend from rotation
and three successes restore it.

Under `health`, set `latency-aware: ON` to reduce traffic to slower backends and
adjust `io-timeout` for idle connections (default 30,000 ms). To terminate TLS on
a TCP listener, put `certificate-file` and `key-file` under a host-level `tls` block.

## Operations

The default config is `/etc/pyx/pyx.yaml`. Use `pyx menu <file>` for interactive editing.
pyx supports a subset of H2O YAML. Check `pyx --test` warnings for ignored directives.
Test mode skips port binding, certificate loading, and backend connections.

| Global setting | Default | Scope |
| --- | ---: | --- |
| `limit-request-body` | 10485760 | Bytes per proxied request (10 MiB) |
| `proxy.timeout.io` | 30000 | Milliseconds without I/O progress |
| `max-connections` | 10000 | Concurrent client connections across all listeners |
| `max-connections-per-ip` | 100 | HTTP connections per IPv4 address or IPv6 /64. Set to 0 for unlimited |

Clients behind one load balancer can share the same per-IP limit. Use `--json-logs`
for structured output and `--log-level debug` for diagnostics.

### systemd

Use absolute paths in `/etc/pyx/pyx.yaml`. The commands below assume a `pyx` account
with read access to the config, keys, certificates, and static files. The installer
enables the unit and runs `systemctl restart`. Without `--user`, the service runs as root.

```sh
sudo install -m 0755 target/release/pyx /usr/local/bin/pyx
sudo -u pyx /usr/local/bin/pyx --test
sudo /usr/local/bin/pyx service install /etc/pyx/pyx.yaml --user pyx
journalctl -u pyx -f
```

Validate changes before `sudo systemctl restart pyx`. SIGTERM or Ctrl-C stops new
connections and allows up to 30 seconds to drain. A second signal exits immediately.

[MIT license](LICENSE)
