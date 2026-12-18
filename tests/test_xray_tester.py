import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import shutil
import ssl
import tempfile
import unittest
from unittest.mock import patch

import xray_tester as app


UUID = "00000000-0000-4000-8000-000000000001"
KEY = "Ra18u6OaZFdMlJb68XGrnPAa1E6Oj_2zYq7iMuEXElA"
ROOT = Path(__file__).resolve().parent.parent
XRAY = app.executable(os.environ.get("XRAY_BINARY"), "xray.exe" if os.name == "nt" else "xray")
CURL = shutil.which("curl")


def vless(query="", host="example.com:443"):
    return f"vless://{UUID}@{host}?{query}"


def encoded(value):
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


class ParsingTests(unittest.TestCase):
    def test_sample_reality_raw_and_tcp_are_equivalent(self):
        configs = [app.parse_link(vless(f"type={network}&security=reality&sni=tradingview.com&pbk={KEY}&sid=53197c66aef53c44"))
                   for network in ("tcp", "raw")]
        self.assertEqual(configs[0].outbound, configs[1].outbound)
        reality = configs[0].outbound["streamSettings"]["realitySettings"]
        self.assertEqual(reality["fingerprint"], "chrome")
        self.assertEqual(reality["publicKey"], KEY)

    def test_html_escaped_separators_and_unicode_name(self):
        proxy = app.parse_link(vless(f"security=reality&amp;pbk={KEY}&amp;sni=google.com#%F0%9F%87%A9%F0%9F%87%AA"))
        self.assertEqual(proxy.name, "🇩🇪")
        self.assertEqual(proxy.outbound["streamSettings"]["realitySettings"]["serverName"], "google.com")

    def test_normalization_does_not_decode_literal_html_entities(self):
        self.assertIn("&notls=1", app.normalize(vless("type=tcp&notls=1")))

    def test_ipv6(self):
        self.assertEqual(app.parse_link(vless(host="[::1]:443")).host, "::1")

    def test_websocket_tls(self):
        proxy = app.parse_link(vless("security=tls&type=ws&path=%2Fws%3Fed%3D2048&host=front.example&alpn=h2,http%2F1.1&fp=chrome"))
        stream = proxy.outbound["streamSettings"]
        self.assertEqual(stream["wsSettings"]["path"], "/ws?ed=2048")
        self.assertEqual(stream["wsSettings"]["headers"], {"Host": "front.example"})
        self.assertEqual(stream["tlsSettings"]["alpn"], ["h2", "http/1.1"])
        self.assertFalse(stream["tlsSettings"]["allowInsecure"])

    def test_grpc_and_flow(self):
        stream = app.parse_link(vless("type=grpc&serviceName=tunnel&mode=multi&authority=front.example")).outbound["streamSettings"]
        self.assertEqual(stream["grpcSettings"], {"serviceName": "tunnel", "multiMode": True, "authority": "front.example"})
        user = app.parse_link(vless("flow=xtls-rprx-vision")).outbound["settings"]["vnext"][0]["users"][0]
        self.assertEqual(user["flow"], "xtls-rprx-vision")

    def test_xhttp_extra(self):
        stream = app.parse_link(vless('type=xhttp&path=%2Fx&extra=%7B%22noGRPCHeader%22%3Atrue%7D')).outbound["streamSettings"]
        self.assertEqual(stream["xhttpSettings"]["extra"], {"noGRPCHeader": True})
        for extra in ("[1]", "invalid"):
            with self.subTest(extra=extra), self.assertRaises(app.InvalidLink):
                app.parse_link(vless("type=xhttp&extra=" + extra))

    def test_trojan_password_and_tls_default(self):
        proxy = app.parse_link("trojan://p%40ss%3Aword@example.com:443?sni=front.example")
        self.assertEqual(proxy.outbound["settings"]["servers"][0]["password"], "p@ss:word")
        self.assertEqual(proxy.outbound["streamSettings"]["security"], "tls")

    def test_shadowsocks_formats(self):
        credential = "aes-256-gcm:secret"
        uris = [f"ss://{credential}@example.com:443#name",
                f"ss://{encoded(credential)}@example.com:443#name",
                f"ss://{encoded(credential + '@example.com:443')}#name"]
        for uri in uris:
            with self.subTest(uri=uri):
                server = app.parse_link(uri).outbound["settings"]["servers"][0]
                self.assertEqual(server["method"], "aes-256-gcm")
                self.assertEqual(server["password"], "secret")

    def test_sample_invalid_shadowsocks_is_not_reinterpreted_as_vless(self):
        with self.assertRaisesRegex(app.InvalidLink, "Shadowsocks requires"):
            app.parse_link(f"ss://{UUID}@example.com:8443?security=reality&pbk={KEY}")

    def test_vmess(self):
        data = {"v": "2", "ps": "My proxy", "add": "example.com", "port": "443",
                "id": UUID, "aid": "0", "net": "ws", "type": "none", "tls": "tls",
                "host": "front.example", "path": "/ws", "sni": "front.example"}
        proxy = app.parse_link("vmess://" + encoded(json.dumps(data)))
        self.assertEqual(proxy.name, "My proxy")
        self.assertEqual(proxy.outbound["streamSettings"]["network"], "ws")
        self.assertEqual(proxy.port, 443)

    def test_bad_links(self):
        for uri in ("hello", "vless://", vless(host="example.com:0"),
                    vless(host="[::1"), vless("security=reality"), "vmess://bm90LWpzb24"):
            with self.subTest(uri=uri), self.assertRaises(app.InvalidLink):
                app.parse_link(uri)

    def test_unsupported_features(self):
        for uri in ("hysteria2://x@example.com:443", vless("type=quic"),
                    vless("security=tls&allowInsecure=1"), "ss://aes-256-gcm:secret@example.com:443?plugin=v2ray-plugin"):
            with self.subTest(uri=uri), self.assertRaises(app.UnsupportedLink):
                app.parse_link(uri)

    def test_file_fences_lists_duplicates_and_bom(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.txt"
            path.write_text("\ufeff# comment\n```yaml\n- '" + vless() + "'\n" + vless() + "\n```\n", encoding="utf-8")
            links, duplicates = app.load_links(path)
            self.assertEqual(links, [(3, vless())])
            self.assertEqual(duplicates, 1)


@unittest.skipUnless(XRAY and CURL, "Install Xray and curl to run real proxy integration tests")
class IntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.requests = 0
        self.response_status = 204
        self.request_received = asyncio.Event()
        self.release_response = asyncio.Event()
        self.release_response.set()
        self.http = await asyncio.start_server(self.handle_http, "127.0.0.1", 0)
        self.http_port = self.http.sockets[0].getsockname()[1]
        self.port = app.Tester(argparse.Namespace()).allocate_port()
        self.config = {"log": {"loglevel": "none"}, "inbounds": [{"listen": "127.0.0.1", "port": self.port,
                  "protocol": "vless", "settings": {"clients": [{"id": UUID}], "decryption": "none"}}],
                  "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
                      {"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": self.http_port}
                  ]}}]}
        await self.start_xray()

    async def start_xray(self):
        path = self.directory / "server.json"
        path.write_text(json.dumps(self.config))
        self.server = await asyncio.create_subprocess_exec(XRAY, "run", "-config", str(path),
                                                         stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        for _ in range(100):
            if self.server.returncode is not None:
                self.fail("Local Xray server failed to start")
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", self.port)
                writer.close()
                await writer.wait_closed()
                break
            except OSError:
                await asyncio.sleep(0.05)
        else:
            self.fail("Timed out waiting for local Xray server")

    async def handle_http(self, reader, writer):
        try:
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
            self.requests += 1
            self.request_received.set()
            await self.release_response.wait()
            status = self.response_status(self.requests) if callable(self.response_status) else self.response_status
            writer.write(f"HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    async def asyncTearDown(self):
        self.release_response.set()
        self.http.close()
        await self.http.wait_closed()
        await app.stop_process(self.server)
        self.temporary.cleanup()

    def good_link(self):
        return vless(host=f"127.0.0.1:{self.port}")

    async def cli(self, links, *extra):
        path = self.directory / "links.txt"
        path.write_text("\n".join(links))
        output = self.directory / "reports"
        process = await asyncio.create_subprocess_exec(
            sys_executable(), str(ROOT / "xray_tester.py"), str(path), "--xray", XRAY,
            "--url", f"http://127.0.0.1:{self.http_port}/", "--output-dir", str(output),
            "--timeout", "0.7", "--startup-timeout", "3", *extra,
            env=dict(os.environ, NO_PROXY="*", no_proxy="*"),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), 20)
        finally:
            await app.stop_process(process)
        self.assertNotEqual(process.returncode, 2, (stdout, stderr))
        return process.returncode, json.loads((output / "results.json").read_text()), output

    async def test_real_proxy_success_failures_and_no_direct_fallback(self):
        wrong = self.good_link().replace(UUID, "00000000-0000-4000-8000-000000000002")
        code, report, output = await self.cli([
            self.good_link(), wrong, "ss://uuid@example.com:443", "hysteria2://x@example.com:443",
            self.good_link() + "&security=reality&pbk=bad", self.good_link(),
        ], "--concurrency", "3")
        self.assertEqual(code, 0)
        self.assertEqual(report["duplicates_skipped"], 1)
        self.assertEqual([row["status"] for row in report["results"]],
                         ["working", "failed", "invalid", "unsupported", "xray_error"])
        self.assertEqual(self.requests, 1, "A bad proxy must never reach the test URL directly")
        self.assertEqual((output / "working.txt").read_text().strip(), self.good_link())
        self.assertGreater(report["results"][0]["latency_ms"], 0)
        self.assertTrue((output / "results.csv").is_file())

    async def test_retries_recover_from_http_failure(self):
        self.response_status = lambda count: 503 if count == 1 else 204
        code, report, _ = await self.cli([self.good_link()], "--retries", "1", "--expect-status", "204")
        self.assertEqual(code, 0)
        self.assertEqual(report["results"][0]["attempts"], 2)
        self.assertEqual(report["results"][0]["http_status"], 204)

    @unittest.skipUnless(shutil.which("openssl"), "openssl required to create a local REALITY target certificate")
    async def test_reality_handshake_with_local_tls_target(self):
        certificate = self.directory / "target.crt"
        key = self.directory / "target.key"
        openssl = await asyncio.create_subprocess_exec(
            shutil.which("openssl"), "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(certificate), "-days", "1", "-subj", "/CN=localhost",
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        self.assertEqual(await openssl.wait(), 0)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(certificate, key)
        context.set_alpn_protocols(["h2", "http/1.1"])
        loop = asyncio.get_running_loop()
        previous_handler = loop.get_exception_handler()

        def target_handshake_errors(loop, details):
            # REALITY's target probing intentionally aborts some TLS handshakes.
            if (details.get("message") == "Error on transport creation for incoming connection"
                    and isinstance(details.get("exception"), (ssl.SSLError, ConnectionResetError))):
                return
            if previous_handler:
                previous_handler(loop, details)
            else:
                loop.default_exception_handler(details)

        loop.set_exception_handler(target_handshake_errors)
        target = await asyncio.start_server(self.handle_http, "127.0.0.1", 0, ssl=context)
        try:
            await app.stop_process(self.server)
            self.config["inbounds"][0]["streamSettings"] = {
                "network": "raw", "security": "reality", "realitySettings": {
                    "target": f"127.0.0.1:{target.sockets[0].getsockname()[1]}",
                    "serverNames": ["localhost"], "shortIds": ["0123456789abcdef"],
                    # Disposable test keypair, never used outside this loopback fixture.
                    "privateKey": "OEVQoI8zdkk9o2Mizvlpq7m1qOjelnVfu1OGJRNU-mM",
                }}
            await self.start_xray()
            link = self.good_link() + ("&type=raw&security=reality&sni=localhost&sid=0123456789abcdef"
                                       "&pbk=Ra18u6OaZFdMlJb68XGrnPAa1E6Oj_2zYq7iMuEXElA")
            code, report, _ = await self.cli([link], "--timeout", "3")
            self.assertEqual(code, 0, report)
            self.assertEqual(report["results"][0]["status"], "working")
        finally:
            target.close()
            await target.wait_closed()
            loop.set_exception_handler(previous_handler)

    async def test_http_redirect_does_not_count_as_working(self):
        self.response_status = 302
        code, report, _ = await self.cli([self.good_link()])
        self.assertEqual(code, 1)
        self.assertEqual(report["results"][0]["status"], "failed")
        self.assertIn("302", report["results"][0]["error"])

    async def test_cancellation_stops_xray_and_curl(self):
        self.release_response.clear()
        args = argparse.Namespace(xray=XRAY, curl=CURL, startup_timeout=3, timeout=10,
                                  retries=0, url=f"http://127.0.0.1:{self.http_port}/", expect_status=None)
        processes = []
        original = asyncio.create_subprocess_exec

        async def record_process(*args, **kwargs):
            process = await original(*args, **kwargs)
            processes.append(process)
            return process

        with patch.object(asyncio, "create_subprocess_exec", record_process):
            task = asyncio.create_task(app.Tester(args).check(1, self.good_link()))
            try:
                await asyncio.wait_for(self.request_received.wait(), 5)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        self.assertEqual(len(processes), 2)
        self.assertTrue(all(process.returncode is not None for process in processes))


def sys_executable():
    import sys
    return sys.executable


if __name__ == "__main__":
    unittest.main()
