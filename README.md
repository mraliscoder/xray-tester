# Xray configuration tester

Read a file of proxy share links and check whether each one can actually fetch an HTTP(S) URL through Xray. A reachable TCP port alone does not count as working.

Requires **Python 3.10+**, **curl**, and **Xray-core**. No pip dependencies. Works on macOS, Linux, and Windows with these executables installed.

## Quick start

```bash
# Download the official Xray binary into ./bin and verify its release SHA-256.
python3 scripts/install_xray.py

# Create a private input file, then replace the example with your own links.
cp configs.example.txt configs.txt

# Test your links, one per line:
python3 xray_tester.py configs.txt
```

On macOS, `brew install xray` also works. Alternatively, download Xray from the [official releases](https://github.com/XTLS/Xray-core/releases) and use `--xray /path/to/xray`. The installer accepts a pinned release, for example `--version v26.11.9`.

Input example (replace the example address, UUID, and REALITY key with your own):

```text
vless://00000000-0000-4000-8000-000000000001@example.com:443?type=tcp&encryption=none&security=reality&sni=www.example.com&pbk=YOUR_PUBLIC_KEY&sid=0123456789abcdef#My%20proxy
```

Plain text files, YAML-style `-` lists, quoted links, and Markdown code fences are accepted. Blank lines and lines beginning with `#` or `//` are skipped. HTML-escaped separators (`&amp;`) are normalized. Exact duplicate links are checked once; different labels remain separate entries.

## Results

The default `results/` directory contains:

- `working.txt`: working links, fastest first, ready to import into your client.
- `results.json`: each link's status, latency, HTTP status, attempts, and error; includes summary counts and original input line numbers.
- `results.csv`: the same individual results in spreadsheet format.

Reports are updated at most once per second during the run and again when it ends. Ctrl+C saves completed results and stops child processes. Output files include the original links and their credentials; input, binaries, and default results are ignored by Git.

Statuses are `working`, `failed` (request or HTTP failure), `invalid` (malformed link), `unsupported` (protocol or feature not implemented), and `xray_error` (Xray rejected the configuration or could not start).

Exit codes: **0** = at least one working link; **1** = no working links; **2** = input/setup error; **130** = interrupted. Results from a previous run in the same output directory are replaced.

## Options

```bash
python3 xray_tester.py configs.txt \
  --concurrency 10 \
  --timeout 15 \
  --retries 1 \
  --url https://www.gstatic.com/generate_204 \
  --expect-status 204 \
  --output-dir results
```

Default: 5 parallel Xray processes, a 5-second startup limit, a 10-second request timeout, and no retries. `--retries 1` allows a second request after a failed first request. Use `--curl /path/to/curl` if needed. Run `python3 xray_tester.py --help` for all options.

Each configuration gets a temporary Xray config and a SOCKS listener bound to `127.0.0.1`. Requests use `socks5h`, so destination DNS resolution goes through the proxy. The generated config has only the tested outbound, with no direct fallback. curl's default config and `NO_PROXY` exclusions are disabled for the probe.

“Working” means the proxy returns an HTTP 2xx response from the chosen URL, or the exact `--expect-status`, within the timeout. Redirects are not followed. HTTPS certificate verification stays enabled, and insecure-TLS share links are reported as unsupported. Latency is the total duration of the successful request, including connection and TLS setup; it is not ICMP ping. Responses larger than 1 MiB are rejected. This is a connectivity check, not a speed, UDP, or anonymity test. Results depend on your network and the target URL; a blocked target may need a different `--url`.

## Supported links

- **VLESS** with optional Vision flow, TLS, or REALITY (`pbk`, `sid`, `sni`, `fp`, `spx`, `pqv`). Missing REALITY fingerprints default to `chrome`.
- **Trojan** (TLS by default).
- **VMess** base64 JSON links.
- **Shadowsocks** SIP002 and legacy base64 links with a cipher method and password. Plugins are unsupported.
- Transports: `tcp` / `raw`, `ws` / `websocket`, `grpc`, `httpupgrade`, `xhttp` / `splithttp`. Common host, path, service name, ALPN, fingerprint, and XHTTP extra settings are translated. Other advanced share-link extensions are not guaranteed; Xray performs the final config validation.

An `ss://UUID@host:port?...security=reality...` link has no Shadowsocks cipher/password and will be reported as invalid. The tester never changes a link's protocol to make it pass.

Configuration mappings follow [Xray's transport documentation](https://xtls.github.io/en/config/transport.html) and [REALITY documentation](https://xtls.github.io/en/config/transports/reality.html).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Parser tests run without Xray. With Xray and curl installed, integration tests start a local HTTP server and a real local Xray server. They check successful proxying, wrong credentials, invalid engine configs, retries, HTTP failures, protection against direct fallback even with `NO_PROXY=*`, and process cleanup on cancellation. A separate REALITY handshake test uses a local TLS target and requires `openssl`. These tests do not contact public proxies. `XRAY_BINARY=/path/to/xray` selects a test binary.
