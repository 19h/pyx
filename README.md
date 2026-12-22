# pyx

pyx is a reverse proxy and file server in Rust. It speaks HTTP/3 to the
browser even if your app only speaks HTTP/1.1. In the same H2O-style YAML
file you can configure a TCP load balancer that accepts [plaintext and TLS
on one port](#move-tcp-clients-to-tls-one-at-a-time).

## HTTP/3 with 1% packet loss

When a queue fills up, slowing down helps. On a noisy link the sender can
cut its rate in half and still lose one packet in a hundred.

pyx starts each HTTP/3 connection with CUBIC. If loss persists after repeated
slowdowns, pyx tries sizing the send window from the measured delivery rate.
The [adaptive controller](src/congestion.rs) requires an initial gain of at
least 25% and falls back to CUBIC if the gain disappears or loss stays too high.

In this test one HTTP/3 connection carried repeated downloads of a 1 MiB file
over a simulated 100 Mbit/s link with 40 ms of round-trip delay. Both columns
show median throughput over three 10-second runs of the same pyx binary.

| Packet loss each way | pyx (default) | pyx (CUBIC only) |
| --- | ---: | ---: |
| 0% | 8.1 MB/s | 8.1 MB/s |
| 1% | **5.0 MB/s** | 0.5 MB/s |

<details>
<summary>Reproduce the measurements on Linux</summary>

Tested with pyx 0.5.0 in release mode. At 1% random loss the adaptive runs
delivered 5.6, 3.5, and 5.0 MB/s. In the second run pyx switched back to
CUBIC. Add `--log-level debug` to the server command to see when it switches.

Start the [local server](#serve-releases-alongside-an-application) below. From
the repository root, start the [UDP relay](examples/load.rs) in another terminal.

```sh
cargo build --release --locked --example load
target/release/examples/load relay 9443:8443 --mbit 100 --delay-ms 20 --loss 100
```

In a third terminal, run the test client. It skips certificate verification.

```sh
target/release/examples/load run --protocol h3 --name localhost --port 9443 \
  --connections 1 --seconds 10 /releases/build.bin
```

Read `MBps` in the output. Restart the relay and pyx between runs. The relay
counts drops per 10,000 packets. Use `--loss 0` for the clean link. To force
CUBIC, add `http3-congestion-control: cubic` at the top of `local.yaml`.

</details>

## Serve releases alongside an application

Serve `/releases` from disk so people can download builds while you restart
the application on port 3000.

This local example uses Rust 1.88+, a C compiler, and OpenSSL.

```sh
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
cd "$(mktemp -d)" && pwd
mkdir releases
truncate -s 1M releases/build.bin
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout key.pem -out cert.pem
```

Save `local.yaml` in the temporary directory printed above.

```yaml
http3-enabled: ON
hosts:
  "localhost:8443":
    listen:
      host: 127.0.0.1
      port: 8443
      ssl: {certificate-file: cert.pem, key-file: key.pem}
    paths:
      "/releases": {file.dir: ./releases, file.dirlisting: ON}
      "/health": {status: ON}
      "/": {proxy.reverse.url: "http://127.0.0.1:3000"}
```

```sh
pyx --test -c local.yaml && pyx -c local.yaml
```

With port 3000 idle, try both routes from another terminal. The `-k` flag
accepts the self-signed test certificate.

```sh
curl -ksS -D - -o /dev/null -r 524288- https://localhost:8443/releases/build.bin
curl -ki https://localhost:8443/
```

The first request fetches the last 512 KiB of the build (`206`). The home
page returns `502` until the app starts. WebSocket upgrades follow the same
proxy route. The `/health` endpoint checks pyx itself.

pyx [reads files](src/server/file_io.rs) in chunks of at most 256 KiB. The
[slow reader test](tests/load.rs) stalls 200 HTTP/2 downloads of a 200 MiB
file and checks that pyx still answers HTTP/3 requests with less than 300 MiB
of additional resident memory.

For a quick file listing without TLS or YAML, `pyx --serve ./releases` listens
on **all IPv4 interfaces** on port 8080.

## Move TCP clients to TLS one at a time

Old log shippers send plaintext to port 1514. Updated shippers start with a
TLS handshake on the same port. pyx detects the handshake, terminates TLS,
and forwards plaintext to the collectors.

```yaml
hosts:
  "logs.internal:1514":
    listen: {type: tcp, host: 10.0.0.10, port: 1514}
    tls:
      certificate-file: /etc/pyx/logs.pem
      key-file: /etc/pyx/logs.key
      transparent-upgrade: ON
    backends:
      - {host: logs1.internal, port: 1514, weight: 200}
      - {host: logs2.internal, port: 1514, weight: 100}
    health: {latency-aware: ON, io-timeout: 300000}
```

pyx probes each collector with a TCP connection and adjusts the 2:1 weighting
by connection latency. Once every client uses TLS, set `transparent-upgrade: OFF`
to refuse plaintext.

## Deploy

If you're migrating from H2O, run `pyx --test -c h2o.yaml` while H2O is
still listening. Test mode skips port binding and certificate loading. pyx
supports a subset of H2O YAML, so check warnings for ignored directives such
as `compress` and custom `access-log` paths. Use `pyx menu <file>` to edit the config.

For public HTTPS, set the hostname and bind to the public address on port
443. Allow TCP and UDP. pyx advertises HTTP/3 via `Alt-Svc`. For Let's Encrypt, use
`ssl: {letsencrypt: ON}` under `listen`, route HTTP-01 challenges on port 80
to pyx, and add this top-level block after accepting the terms.

```yaml
letsencrypt:
  enabled: ON
  terms-of-service-agreed: ON
  cache-dir: /var/lib/pyx/letsencrypt
```

| Global setting | Default | What it limits |
| --- | ---: | --- |
| `max-connections` | 100000 | Client connections across all listeners |
| `max-connections-per-ip` | 100 | HTTP connections per IPv4 address or IPv6 /64 |
| `limit-request-body` | 10485760 | Proxied request body in bytes (10 MiB) |
| `proxy.timeout.io` | 30000 | Milliseconds without upload progress or a response from the upstream |

### systemd

Use absolute paths in `/etc/pyx/pyx.yaml`. The `pyx` account needs read access
to the config, certificates, keys, and files, plus write access to the ACME
cache if enabled. Run from the repository root.

```sh
sudo install -m 0755 target/release/pyx /usr/local/bin/pyx
sudo -u pyx /usr/local/bin/pyx --test
sudo /usr/local/bin/pyx service install /etc/pyx/pyx.yaml --user pyx
journalctl -u pyx -f
```

The installer enables the unit and runs `systemctl restart`. Without `--user`
the service runs as root. On SIGTERM, pyx gives existing connections up to
30 seconds to finish. A second signal forces immediate exit.

[MIT license](LICENSE)
