#!/usr/bin/env python3
"""Test share links using an isolated Xray process and a proxied HTTP request."""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import csv
import io
import json
import math
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from urllib.parse import parse_qs, unquote, urlsplit


class InvalidLink(ValueError):
    pass


class UnsupportedLink(InvalidLink):
    pass


@dataclass
class Proxy:
    uri: str
    name: str
    protocol: str
    host: str
    port: int
    outbound: dict


@dataclass
class Result:
    line: int
    uri: str
    name: str = ""
    protocol: str = ""
    host: str = ""
    port: int | None = None
    status: str = "invalid"
    latency_ms: float | None = None
    http_status: int | None = None
    attempts: int = 0
    error: str = ""


def decode64(value: str) -> str:
    try:
        value = value.strip()
        return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True).decode("utf-8")
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise InvalidLink("Invalid base64 data") from exc


def normalize(line: str) -> str:
    line = line.strip()
    if line.startswith("- "):
        line = line[2:].strip()
    if len(line) >= 2 and line[0] == line[-1] and line[0] in "\"'":
        line = line[1:-1]
    # Decode separators only: html.unescape would also change literal '&not...' parameters.
    return line.replace("&amp;", "&").replace("&#38;", "&").replace("&#x26;", "&")


def load_links(path: Path) -> tuple[list[tuple[int, str]], int]:
    links, seen, duplicates = [], set(), 0
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        uri = normalize(line)
        if not uri or uri.startswith(("#", "//", "```")):
            continue
        if uri in seen:
            duplicates += 1
            continue
        seen.add(uri)
        links.append((number, uri))
    return links, duplicates


def endpoint(parsed) -> tuple[str, int]:
    try:
        host, port = parsed.hostname, parsed.port
    except ValueError as exc:
        raise InvalidLink("Invalid server address or port") from exc
    if not host or port is None or not 1 <= port <= 65535:
        raise InvalidLink("A server address and port (1–65535) are required")
    return host, port


def stream_settings(q: dict[str, str], default_security: str = "none") -> dict:
    network = q.get("type", "tcp").lower()
    network = {"tcp": "raw", "websocket": "ws", "splithttp": "xhttp"}.get(network, network)
    if network not in {"raw", "ws", "grpc", "httpupgrade", "xhttp"}:
        raise UnsupportedLink(f"Unsupported transport: {network}")
    security = q.get("security", default_security).lower()
    if security not in {"none", "tls", "reality"}:
        raise UnsupportedLink(f"Unsupported transport security: {security}")
    if security == "reality" and network not in {"raw", "grpc", "xhttp"}:
        raise InvalidLink("REALITY requires raw/tcp, gRPC, or XHTTP transport")
    settings: dict = {"network": network, "security": security}
    sni = q.get("sni", q.get("serverName", ""))
    if security == "reality":
        key = q.get("pbk", "")
        if not key:
            raise InvalidLink("REALITY link is missing its public key (pbk)")
        reality = {"serverName": sni, "fingerprint": q.get("fp") or "chrome",
                   "publicKey": key, "shortId": q.get("sid", "")}
        if "spx" in q:
            reality["spiderX"] = q["spx"]
        if "pqv" in q:
            reality["mldsa65Verify"] = q["pqv"]
        settings["realitySettings"] = reality
    elif security == "tls":
        tls: dict = {"serverName": sni, "allowInsecure": False}
        if "alpn" in q:
            tls["alpn"] = q["alpn"].split(",")
        if q.get("fp"):
            tls["fingerprint"] = q["fp"]
        # Never silently weaken certificate verification for a supplied link.
        if any(q.get(k, "").lower() in {"1", "true"} for k in ("allowInsecure", "insecure")):
            raise UnsupportedLink("Links requiring insecure TLS are not supported")
        if q.get("ech"):
            raise UnsupportedLink("ECH share-link settings are not supported")
        settings["tlsSettings"] = tls

    host, path = q.get("host", ""), q.get("path") or "/"
    if network == "ws":
        ws: dict = {"path": path}
        if host:
            ws["headers"] = {"Host": host}
        if q.get("ed"):
            ws["maxEarlyData"] = int(q["ed"])
            ws["earlyDataHeaderName"] = q.get("eh", "Sec-WebSocket-Protocol")
        settings["wsSettings"] = ws
    elif network == "grpc":
        settings["grpcSettings"] = {
            "serviceName": q.get("serviceName", q.get("path", "")),
            "multiMode": q.get("mode", "gun") == "multi",
        }
        if q.get("authority", host):
            settings["grpcSettings"]["authority"] = q.get("authority", host)
    elif network in {"httpupgrade", "xhttp"}:
        transport: dict = {"path": path, "host": host}
        if network == "xhttp":
            transport["mode"] = q.get("mode", "auto")
            if q.get("extra"):
                try:
                    extra = json.loads(q["extra"])
                except ValueError as exc:
                    raise InvalidLink("XHTTP extra must be a JSON object") from exc
                if not isinstance(extra, dict):
                    raise InvalidLink("XHTTP extra must be a JSON object")
                transport["extra"] = extra
        settings[network + "Settings"] = transport
    elif q.get("headerType", "none") != "none":
        if q["headerType"] != "http":
            raise UnsupportedLink(f"Unsupported raw header type: {q['headerType']}")
        request: dict = {"path": path.split(",")}
        if host:
            request["headers"] = {"Host": host.split(",")}
        settings["rawSettings"] = {"header": {"type": "http", "request": request}}
    return settings


def parse_link(uri: str) -> Proxy:
    uri = normalize(uri)
    scheme = uri.partition("://")[0].lower()
    if "://" not in uri:
        raise InvalidLink("Expected a proxy share link, one per line")
    if scheme not in {"vless", "vmess", "trojan", "ss"}:
        raise UnsupportedLink(f"Unsupported protocol: {scheme}")
    if scheme == "vmess":
        payload, _, fragment = uri[8:].partition("#")
        try:
            data = json.loads(decode64(payload))
        except ValueError as exc:
            raise InvalidLink("VMess requires a base64-encoded JSON share link") from exc
        if not isinstance(data, dict):
            raise InvalidLink("VMess payload must be a JSON object")
        if not data.get("add") or not data.get("id"):
            raise InvalidLink("VMess link requires add, port, and id")
        try:
            port = int(data.get("port", 0))
            alter_id = int(data.get("aid", 0))
        except (ValueError, TypeError) as exc:
            raise InvalidLink("Invalid VMess port or alter ID") from exc
        if not 1 <= port <= 65535:
            raise InvalidLink("Invalid VMess port")
        q = {str(k): str(v) for k, v in data.items() if v is not None}
        q["type"] = str(data.get("net", "tcp"))
        q["security"] = str(data.get("tls") or "none")
        q["headerType"] = str(data.get("type") or "none")
        user = {"id": str(data["id"]), "alterId": alter_id, "security": data.get("scy") or "auto"}
        host = str(data["add"])
        outbound = {"protocol": "vmess", "settings": {"vnext": [
            {"address": host, "port": port, "users": [user]}]}, "streamSettings": stream_settings(q)}
        return Proxy(uri, unquote(fragment) or str(data.get("ps") or host), scheme, host, port, outbound)

    # Legacy Shadowsocks encodes method:password@server:port as a single base64 value.
    if scheme == "ss" and "@" not in uri.split("#", 1)[0].split("?", 1)[0]:
        payload, _, fragment = uri[5:].partition("#")
        uri_to_parse = "ss://" + decode64(payload) + ("#" + fragment if fragment else "")
    else:
        uri_to_parse = uri
    try:
        parsed = urlsplit(uri_to_parse)
        host, port = endpoint(parsed)
        q = {key: values[-1] for key, values in parse_qs(parsed.query, keep_blank_values=True).items()}
        name = unquote(parsed.fragment) or f"{host}:{port}"
        credentials = unquote(parsed.netloc.rsplit("@", 1)[0]) if "@" in parsed.netloc else ""
        if not credentials:
            raise InvalidLink("Link is missing credentials")
        if scheme == "ss":
            if q.get("plugin"):
                raise UnsupportedLink("Shadowsocks plugins are not supported")
            if ":" not in credentials:
                try:
                    credentials = decode64(credentials)
                except InvalidLink as exc:
                    raise InvalidLink("Shadowsocks requires method:password credentials (plain or base64)") from exc
            method, separator, password = credentials.partition(":")
            if not separator or not method or not password:
                raise InvalidLink("Shadowsocks requires a cipher method and password; a UUID alone is invalid")
            server = {"address": host, "port": port, "method": method, "password": password}
            outbound = {"protocol": "shadowsocks", "settings": {"servers": [server]},
                        "streamSettings": stream_settings(q)}
        elif scheme == "trojan":
            server = {"address": host, "port": port, "password": credentials}
            outbound = {"protocol": "trojan", "settings": {"servers": [server]},
                        "streamSettings": stream_settings(q, "tls")}
        else:
            user = {"id": credentials, "encryption": q.get("encryption") or "none"}
            if q.get("flow"):
                user["flow"] = q["flow"]
            outbound = {"protocol": "vless", "settings": {"vnext": [
                {"address": host, "port": port, "users": [user]}]}, "streamSettings": stream_settings(q)}
        return Proxy(uri, name, scheme, host, port, outbound)
    except (ValueError, TypeError) as exc:
        if isinstance(exc, InvalidLink):
            raise
        raise InvalidLink(f"Malformed link: {exc}") from exc


def make_config(proxy: Proxy, port: int) -> dict:
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "test-in", "listen": "127.0.0.1", "port": port,
                      "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
        # A single outbound deliberately gives requests no direct-connection fallback.
        "outbounds": [dict(proxy.outbound, tag="test-proxy")],
    }


async def stop_process(process) -> None:
    if process is None or process.returncode is not None:
        return
    try:
        process.terminate()
    except ProcessLookupError:
        return
    try:
        await asyncio.wait_for(process.wait(), 2)
    except asyncio.TimeoutError:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        await process.wait()


async def wait_ready(process, port: int, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.returncode is not None:
            raise RuntimeError(f"Xray exited during startup (code {process.returncode})")
        writer = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 0.2)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            reply = await asyncio.wait_for(reader.readexactly(2), 0.2)
            if reply == b"\x05\x00" and process.returncode is None:
                return
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            if writer:
                writer.close()
                await writer.wait_closed()
        await asyncio.sleep(0.05)
    raise RuntimeError("Xray SOCKS listener did not become ready before the startup timeout")


async def http_probe(curl: str, port: int, url: str, timeout: float) -> tuple[int, float, str]:
    process = None
    try:
        process = await asyncio.create_subprocess_exec(
            curl, "--disable", "--silent", "--show-error", "--noproxy", "",
            "--proxy", f"socks5h://127.0.0.1:{port}", "--max-time", str(timeout),
            "--connect-timeout", str(timeout), "--max-filesize", "1048576",
            "--output", os.devnull, "--write-out", "%{http_code}\t%{time_total}",
            "--url", url, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout + 1)
        except asyncio.TimeoutError:
            return 0, 0, f"HTTP request timed out after {timeout:g}s"
        if process.returncode:
            return 0, 0, stderr.decode(errors="replace").strip() or f"curl exited with code {process.returncode}"
        try:
            status, duration = stdout.decode().strip().split("\t")
            return int(status), round(float(duration) * 1000, 2), ""
        except ValueError:
            return 0, 0, "Unexpected response from curl"
    finally:
        await stop_process(process)


def log_tail(log) -> str:
    log.flush()
    log.seek(max(0, log.seek(0, os.SEEK_END) - 4096))
    return log.read().decode(errors="replace").strip()


def clean_error(message: str, proxy: Proxy) -> str:
    # Xray diagnostics can echo credentials. Keep report errors useful without copying them.
    secrets = [proxy.uri]
    settings = proxy.outbound["settings"]
    for server in settings.get("servers", []) + settings.get("vnext", []):
        secrets.extend(str(server[k]) for k in ("password", "id") if server.get(k))
        for user in server.get("users", []):
            secrets.extend(str(user[k]) for k in ("password", "id") if user.get(k))
    for secret in secrets:
        message = message.replace(secret, "[redacted]")
    return message[-4000:]


class Tester:
    def __init__(self, args):
        self.args = args
        self.ports: set[int] = set()

    def allocate_port(self) -> int:
        for _ in range(100):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            if port not in self.ports:
                self.ports.add(port)
                return port
        raise RuntimeError("Could not allocate a local SOCKS port")

    async def check(self, line: int, uri: str) -> Result:
        result = Result(line=line, uri=uri)
        try:
            proxy = parse_link(uri)
        except InvalidLink as exc:
            result.status = "unsupported" if isinstance(exc, UnsupportedLink) else "invalid"
            result.error = str(exc)
            return result
        for key in ("name", "protocol", "host", "port"):
            setattr(result, key, getattr(proxy, key))
        result.status = "failed"
        process, port = None, None
        with tempfile.TemporaryDirectory(prefix="xraytester-") as temporary:
            with tempfile.TemporaryFile() as log:
                try:
                    port = self.allocate_port()
                    config = Path(temporary) / "config.json"
                    config.write_text(json.dumps(make_config(proxy, port)), encoding="utf-8")
                    config.chmod(0o600)
                    process = await asyncio.create_subprocess_exec(
                        self.args.xray, "run", "-config", str(config),
                        stdout=log, stderr=log,
                    )
                    try:
                        await wait_ready(process, port, self.args.startup_timeout)
                    except RuntimeError as exc:
                        result.status = "xray_error"
                        result.error = clean_error(f"{exc}\n{log_tail(log)}", proxy)
                        return result
                    for attempt in range(self.args.retries + 1):
                        result.attempts = attempt + 1
                        status, latency, error = await http_probe(
                            self.args.curl, port, self.args.url, self.args.timeout)
                        result.http_status = status or None
                        expected = self.args.expect_status
                        if not error and (status == expected if expected else 200 <= status < 300):
                            result.status, result.latency_ms, result.error = "working", latency, ""
                            return result
                        result.error = error or f"Unexpected HTTP status {status}"
                    detail = log_tail(log)
                    if detail:
                        result.error = clean_error(result.error + "\n" + detail, proxy)
                except (OSError, RuntimeError) as exc:
                    result.status, result.error = "xray_error", clean_error(str(exc), proxy)
                finally:
                    await stop_process(process)
                    if port is not None:
                        self.ports.discard(port)
        return result


def atomic_write(path: Path, content: str) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix="." + path.name, dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def save_results(args, results: list[Result], total: int, duplicates: int) -> None:
    args.output_dir.mkdir(parents=True, exist_ok=True)
    ordered = sorted(results, key=lambda row: row.line)
    working = sorted((row for row in ordered if row.status == "working"), key=lambda row: row.latency_ms)
    report = {
        "updated_at": datetime.now(timezone.utc).isoformat(), "test_url": args.url,
        "expected_status": args.expect_status or "2xx", "total": total,
        "completed": len(results), "duplicates_skipped": duplicates,
        "summary": {status: sum(row.status == status for row in results)
                    for status in ("working", "failed", "invalid", "unsupported", "xray_error")},
        "results": [asdict(row) for row in ordered],
    }
    atomic_write(args.output_dir / "results.json", json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    atomic_write(args.output_dir / "working.txt", "".join(row.uri + "\n" for row in working))
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=list(Result.__dataclass_fields__))
    writer.writeheader()
    writer.writerows(asdict(row) for row in ordered)
    atomic_write(args.output_dir / "results.csv", output.getvalue())


def console_text(value: str) -> str:
    return "".join(char if char.isprintable() else " " for char in value)


async def run(args, links, duplicates) -> int:
    tester, results = Tester(args), []
    last_save = time.monotonic()
    queue = asyncio.Queue()
    for item in links:
        queue.put_nowait(item)
    save_results(args, results, len(links), duplicates)

    async def worker():
        nonlocal last_save
        while not queue.empty():
            line, uri = queue.get_nowait()
            result = await tester.check(line, uri)
            results.append(result)
            if time.monotonic() - last_save >= 1:
                save_results(args, results, len(links), duplicates)
                last_save = time.monotonic()
            detail = f"{result.latency_ms:.0f} ms" if result.status == "working" else result.error.split("\n", 1)[0]
            label = console_text(result.name or f"line {line}")[:70]
            print(f"[{len(results)}/{len(links)}] {result.status.upper():11} {label}  {console_text(detail)[:180]}", flush=True)

    tasks = [asyncio.create_task(worker()) for _ in range(min(args.concurrency, len(links)))]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        save_results(args, results, len(links), duplicates)
    working = sum(row.status == "working" for row in results)
    print(f"\n{working}/{len(links)} working; {duplicates} duplicate(s) skipped. Reports: {args.output_dir.resolve()}")
    return 0 if working else 1


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def positive_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite positive number")
    return number


def executable(value: str | None, name: str) -> str | None:
    candidates = [value] if value else [str(Path(__file__).parent / "bin" / name), name]
    for candidate in candidates:
        found = shutil.which(candidate)
        if found:
            return str(Path(found).resolve())
    return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("file", type=Path, help="UTF-8 file containing one share link per line")
    parser.add_argument("--output-dir", type=Path, default=Path("results"))
    parser.add_argument("--concurrency", type=positive_int, default=5)
    parser.add_argument("--timeout", type=positive_float, default=10, help="HTTP timeout per attempt, seconds")
    parser.add_argument("--startup-timeout", type=positive_float, default=5)
    parser.add_argument("--retries", type=int, default=0, help="Additional HTTP attempts after a failed attempt")
    parser.add_argument("--url", default="https://www.gstatic.com/generate_204", help="Test URL (no redirects followed)")
    parser.add_argument("--expect-status", type=int, help="Require this HTTP status instead of any 2xx")
    parser.add_argument("--xray", help="Xray executable; defaults to ./bin/xray or PATH")
    parser.add_argument("--curl", help="curl executable; defaults to PATH")
    args = parser.parse_args(argv)
    if args.retries < 0:
        parser.error("--retries must not be negative")
    if args.expect_status is not None and not 100 <= args.expect_status <= 599:
        parser.error("--expect-status must be between 100 and 599")
    try:
        url = urlsplit(args.url)
        if url.scheme not in {"http", "https"} or not url.hostname or url.username or url.password:
            raise ValueError()
        _ = url.port
    except ValueError:
        parser.error("--url must be an HTTP(S) URL without credentials")
    try:
        links, duplicates = load_links(args.file)
        if not links:
            parser.error("input file contains no links")
        outputs = {(args.output_dir / name).resolve() for name in ("results.json", "results.csv", "working.txt")}
        if args.file.resolve() in outputs:
            parser.error("input file must not be one of the output files")
    except (OSError, UnicodeError) as exc:
        parser.error(str(exc))
    args.xray = executable(args.xray, "xray.exe" if os.name == "nt" else "xray")
    args.curl = executable(args.curl, "curl.exe" if os.name == "nt" else "curl")
    if not args.xray:
        parser.error("Xray not found. Run: python3 scripts/install_xray.py (or use --xray /path/to/xray)")
    if not args.curl:
        parser.error("curl not found. Install curl or pass --curl /path/to/curl")
    print(f"Testing {len(links)} configurations through {args.url} ({args.concurrency} concurrent)", flush=True)
    try:
        return asyncio.run(run(args, links, duplicates))
    except KeyboardInterrupt:
        print("\nInterrupted. Completed results have been saved; child processes stopped.", file=sys.stderr)
        return 130
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
