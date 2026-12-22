#!/usr/bin/env python3
"""Local end-to-end test for the CVE-2026-114015 mitmproxy addon.

Requires mitmproxy's dependencies to be installed (e.g. `uv pip install -e .`
in a venv) plus curl and openssl. Starts short-lived local HTTPS target and
mitmdump processes on 127.0.0.1 ephemeral ports; no external network, no
/etc/hosts changes, no root required.

    /path/to/venv/bin/python test_cve_2026_114015_e2e.py
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CERTS = HERE.parent / "certs"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def find_mitmdump() -> Path:
    env = os.environ.get("MITMDUMP")
    if env and Path(env).is_file():
        return Path(env)
    sibling = Path(sys.executable).with_name("mitmdump")
    if sibling.is_file():
        return sibling
    found = shutil.which("mitmdump")
    if found:
        return Path(found)
    raise SystemExit(
        "mitmdump not found; install mitmproxy deps or run with the venv python"
    )


class TargetServer:
    def __init__(self, port: int):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(str(CERTS / "victim_leaf.pem"), str(CERTS / "victim.key"))
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(16)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            tls = self.ctx.wrap_socket(conn, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
            body = b"<!doctype html><html><body><h1>hello</h1></body></html>"
            tls.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                + b"Content-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            tls.close()
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(2)


class ProxyProcess:
    def __init__(self, mitmdump: Path, port: int, td: Path, extra: list[str]):
        self.conf = td / f"conf-{port}"
        self.conf.mkdir()
        self.log = td / "cve.log"
        self.cache = td / "cache"
        self.out_path = td / f"mitm-{port}.out"
        self.out = self.out_path.open("wb")
        cmd = [
            str(mitmdump),
            "--set",
            f"confdir={self.conf}",
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            str(port),
            "--cve-hosts",
            "victim.example",
            "--cve-connect-ip",
            "victim.example=127.0.0.1",
            "--cve-log-file",
            str(self.log),
            "--cve-cache-dir",
            str(self.cache),
            "--ssl-insecure",
            "--flow-detail",
            "0",
            *extra,
        ]
        self.proc = subprocess.Popen(
            cmd, stdout=self.out, stderr=subprocess.STDOUT, start_new_session=True
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    "mitmdump exited early:\n"
                    + self.out_path.read_text(errors="replace")[-3000:]
                )
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("mitmdump did not start listening")

    def close(self):
        try:
            os.killpg(self.proc.pid, signal.SIGTERM)
            self.proc.wait(timeout=5)
        except Exception:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except Exception:
                pass
        self.out.close()


def test_addon_units() -> None:
    from mitmproxy import ctx, options
    from mitmproxy.addons import cve_2026_114015
    from mitmproxy.tools import cmdline

    opts = options.Options()
    ctx.options = opts
    addon = cve_2026_114015.Cve2026114015()

    class Loader:
        def add_option(self, name, typespec, default, help, choices=None):
            opts.add_option(name, typespec, default, help, choices)

    addon.load(Loader())
    opts.update(
        cve_hosts=["Example.COM.", "*.wild.test"],
        sslip_ip=["203.0.113.5"],
        cve_connect_ip=["foo.test=10.0.0.1"],
        cve_chain_host=["bar.test=baz.test"],
    )
    addon.configure({"cve_hosts", "sslip_ip", "cve_connect_ip", "cve_chain_host"})
    assert "example.com" in addon.hosts
    assert "203-0-113-5.sslip.io" in addon.hosts
    assert "foo.test" in addon.hosts
    assert addon.wildcards == ["wild.test"]
    assert addon.connect_ips == {
        "203-0-113-5.sslip.io": "203.0.113.5",
        "foo.test": "10.0.0.1",
    }
    assert addon.chain_sources == {"bar.test": "baz.test"}
    assert addon._is_target("example.com")
    assert addon._is_target("sub.wild.test")
    assert not addon._is_target("wild.test")
    assert not addon._is_target("evil.test")

    parser = argparse.ArgumentParser()
    cmdline.common_options(parser, opts)
    args = parser.parse_args(
        ["--cve-hosts", "a.test", "--sslip-ip", "192.0.2.7", "--cve-no-inject"]
    )
    assert args.cve_hosts == ["a.test"]
    assert args.sslip_ip == ["192.0.2.7"]
    assert args.cve_no_inject is True

    html = cve_2026_114015.inject_badge("<html><body><p>x</p></body></html>")
    assert html.count('id="__cve114015_badge"') == 1
    assert html.index('id="__cve114015_badge"') < html.index("</body>")
    assert all(ord(c) < 128 for c in html), "badge should not contain emoji"
    print("[ok] addon configure/CLI/injection unit checks")


def test_e2e(mitmdump: Path) -> None:
    td = Path(tempfile.mkdtemp(prefix="cve114015-e2e-"))
    target_port = free_port()
    target = TargetServer(target_port)
    try:
        # Run 1: default injection enabled
        proxy_port = free_port()
        proxy = ProxyProcess(mitmdump, proxy_port, td, [])
        try:
            res = subprocess.run(
                [
                    "curl",
                    "-sk",
                    "--max-time",
                    "15",
                    "-x",
                    f"http://127.0.0.1:{proxy_port}",
                    f"https://victim.example:{target_port}/",
                ],
                capture_output=True,
                timeout=20,
            )
            body = res.stdout.decode("utf-8", "replace")
            assert res.returncode == 0, res.stderr.decode(errors="replace")
            assert "__cve114015_badge" in body and "hello" in body, body
            print("[ok] curl via mitmdump got injected HTML badge")

            out = subprocess.run(
                [
                    "openssl",
                    "s_client",
                    "-proxy",
                    f"127.0.0.1:{proxy_port}",
                    "-connect",
                    f"victim.example:{target_port}",
                    "-servername",
                    "victim.example",
                    "-showcerts",
                ],
                input=b"",
                capture_output=True,
                timeout=20,
            )
            text = out.stdout.decode("latin1", "replace")
            blocks = re.findall(
                r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                text,
                re.DOTALL,
            )
            assert out.returncode == 0, out.stderr.decode("latin1", "replace")
            assert len(blocks) == 2, f"expected malformed leaf + genuine leaf, got {len(blocks)}"
            first = subprocess.run(
                ["openssl", "x509", "-noout", "-dates"],
                input=blocks[0].encode("ascii"),
                capture_output=True,
                check=True,
            ).stdout.decode()
            assert "Bad time value" in first, first
            print("[ok] wire chain over proxy is [malformed leaf, genuine chain]")

            log_text = proxy.log.read_text()
            for marker in (
                "UPSTREAM_ROUTE",
                "MITM_TARGET",
                "MITM_TLS_OK",
                "MITM_REQ",
                "MITM_RESP",
                "MITM_INJECT",
            ):
                assert marker in log_text, f"missing {marker} in log:\n{log_text}"
            print("[ok] CVE MITM log markers present")
        finally:
            proxy.close()

        # Run 2: --cve-no-inject returns original body (cache reused)
        proxy_port2 = free_port()
        proxy2 = ProxyProcess(mitmdump, proxy_port2, td, ["--cve-no-inject"])
        try:
            res = subprocess.run(
                [
                    "curl",
                    "-sk",
                    "--max-time",
                    "15",
                    "-x",
                    f"http://127.0.0.1:{proxy_port2}",
                    f"https://victim.example:{target_port}/",
                ],
                capture_output=True,
                timeout=20,
            )
            body = res.stdout.decode("utf-8", "replace")
            assert res.returncode == 0, res.stderr.decode(errors="replace")
            assert "__cve114015_badge" not in body and "hello" in body, body
            print("[ok] --cve-no-inject returns original HTML")
        finally:
            proxy2.close()
    finally:
        target.close()
        shutil.rmtree(td, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--units-only", action="store_true")
    args = ap.parse_args()
    test_addon_units()
    if not args.units_only:
        test_e2e(find_mitmdump())
    print("E2E TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
