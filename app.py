#!/usr/bin/env python3
"""Authenticated egress measurement helper (stdlib only, no curl).

The caller supplies a temporary HTTP proxy and one of a small allowlist of
measurement URLs.  The service opens a CONNECT tunnel through the proxy,
wraps TLS to the target, issues one GET, and returns status, timing, byte
count and (for small responses) the response body.  It intentionally does
not log request bodies, proxy credentials, or destination details.
"""

import base64
import hmac
import json
import os
import re
import socket
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

TOKEN = os.environ.get("SERVICE_TOKEN", "")
ALLOWED_HOSTS = {
    "api.ipify.org",
    "my.ippure.com",
    "www.google.com",
    "speed.cloudflare.com",
}
PROXY_HOST_RE = re.compile(r"^[a-z0-9.-]+\.bringyour\.com$", re.I)
MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 64 * 1024


def valid_proxy(proxy):
    if not isinstance(proxy, dict):
        return False
    host = proxy.get("host")
    port = proxy.get("port")
    scheme = proxy.get("scheme", "http")
    username = proxy.get("username", "")
    password = proxy.get("password", "")
    return (
        isinstance(host, str)
        and bool(PROXY_HOST_RE.fullmatch(host))
        and isinstance(port, int)
        and 1 <= port <= 65535
        and scheme in ("http", "https")
        and isinstance(username, str)
        and len(username) <= 512
        and isinstance(password, str)
        and len(password) <= 512
        and "\n" not in username
        and "\r" not in username
        and "\n" not in password
        and "\r" not in password
    )


def _read_until(sock, marker, limit, deadline):
    buf = b""
    while marker not in buf:
        if len(buf) > limit:
            raise ValueError("header_too_large")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timeout")
        sock.settimeout(remaining)
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    head, rest = buf.split(marker, 1)
    return head, rest


def _measure(proxy, parsed, timeout, discard_body):
    deadline = time.monotonic() + timeout
    target_host = parsed.hostname
    target_port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    sock = socket.create_connection(
        (proxy["host"], int(proxy["port"])),
        timeout=max(1.0, deadline - time.monotonic()),
    )
    try:
        if proxy.get("scheme") == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=proxy["host"])
        auth = base64.b64encode(
            f"{proxy.get('username', '')}:{proxy.get('password', '')}".encode()
        ).decode()
        connect_req = (
            f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
            f"Host: {target_host}:{target_port}\r\n"
            f"Proxy-Authorization: Basic {auth}\r\n"
            "Proxy-Connection: close\r\n\r\n"
        )
        sock.sendall(connect_req.encode())
        head, rest = _read_until(sock, b"\r\n\r\n", 65536, deadline)
        status_line = head.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
        parts = status_line.split()
        if len(parts) < 2 or parts[1] != "200":
            return {"ok": False, "error": "proxy_connect_failed",
                    "proxy_status": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None}
        if rest:
            raise ConnectionError("unexpected_proxy_bytes")

        ctx = ssl.create_default_context()
        sock.settimeout(max(1.0, deadline - time.monotonic()))
        tls = ctx.wrap_socket(sock, server_hostname=target_host)
        sock = tls
        get_req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        )
        tls.sendall(get_req.encode())
        head, rest = _read_until(tls, b"\r\n\r\n", 262144, deadline)
        lines = head.decode("iso-8859-1", "replace").split("\r\n")
        status = int(lines[0].split()[1])
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        body = bytearray()
        total = 0
        download_started = time.monotonic()

        def feed(chunk):
            nonlocal total
            total += len(chunk)
            if not discard_body and len(body) <= MAX_RESPONSE_BYTES:
                body.extend(chunk[: MAX_RESPONSE_BYTES + 1 - len(body)])

        if headers.get("transfer-encoding", "").lower() == "chunked":
            buf = rest
            while True:
                while b"\r\n" not in buf:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("timeout")
                    tls.settimeout(remaining)
                    chunk = tls.recv(65536)
                    if not chunk:
                        raise ConnectionError("closed")
                    buf += chunk
                size_line, buf = buf.split(b"\r\n", 1)
                size = int(size_line.split(b";")[0].strip(), 16)
                if size == 0:
                    break
                while len(buf) < size + 2:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("timeout")
                    tls.settimeout(remaining)
                    chunk = tls.recv(65536)
                    if not chunk:
                        raise ConnectionError("closed")
                    buf += chunk
                feed(buf[:size])
                buf = buf[size + 2:]
        else:
            feed(rest)
            length = headers.get("content-length")
            want = int(length) if length and length.isdigit() else None
            while want is None or total < want:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("timeout")
                tls.settimeout(remaining)
                chunk = tls.recv(65536)
                if not chunk:
                    break
                feed(chunk)
        elapsed = time.monotonic() - download_started
        result = {
            "ok": True,
            "status": status,
            "bytes": total,
            "speed_bytes_per_second": (total / elapsed) if elapsed > 0 else 0,
            "curl_time_seconds": elapsed,
        }
        if not discard_body:
            result["body"] = bytes(body[:MAX_RESPONSE_BYTES]).decode("utf-8", "replace")
            result["body_truncated"] = total > MAX_RESPONSE_BYTES
        return result
    finally:
        try:
            sock.close()
        except Exception:
            pass


def run_measurement(proxy, item):
    if not isinstance(item, dict):
        return {"ok": False, "error": "invalid_request"}
    name = item.get("name")
    url = item.get("url")
    timeout = item.get("timeout", 45)
    discard_body = bool(item.get("discard_body", False))
    if not isinstance(name, str) or not name or len(name) > 64:
        return {"ok": False, "error": "invalid_name"}
    if not isinstance(url, str):
        return {"name": name, "ok": False, "error": "invalid_url"}
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        return {"name": name, "ok": False, "error": "url_not_allowed"}
    if not isinstance(timeout, (int, float)) or not 1 <= timeout <= 150:
        return {"name": name, "ok": False, "error": "invalid_timeout"}
    started = time.monotonic()
    try:
        result = _measure(proxy, parsed, float(timeout), discard_body)
    except TimeoutError:
        result = {"ok": False, "error": "timeout"}
    except Exception as exc:  # never crash the handler; class name only
        result = {"ok": False, "error": "measure_failed",
                  "error_class": type(exc).__name__}
    result["name"] = name
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "egress-check/1.1"

    def log_message(self, format, *args):
        return

    def send_json(self, status, payload):
        body = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {"ok": True})
        else:
            self.send_json(404, {"ok": False, "error": "not_found"})

    def do_POST(self):
        try:
            if self.path != "/test":
                self.send_json(404, {"ok": False, "error": "not_found"})
                return
            supplied = self.headers.get("X-Service-Token", "")
            if not TOKEN or not hmac.compare_digest(supplied, TOKEN):
                self.send_json(401, {"ok": False, "error": "unauthorized"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_REQUEST_BYTES:
                self.send_json(400, {"ok": False, "error": "invalid_length"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self.send_json(400, {"ok": False, "error": "invalid_json"})
                return
            proxy = payload.get("proxy") if isinstance(payload, dict) else None
            requests = payload.get("requests") if isinstance(payload, dict) else None
            if not valid_proxy(proxy):
                self.send_json(400, {"ok": False, "error": "invalid_proxy"})
                return
            if not isinstance(requests, list) or not 1 <= len(requests) <= 8:
                self.send_json(400, {"ok": False, "error": "invalid_requests"})
                return
            results = [run_measurement(proxy, item) for item in requests]
            self.send_json(200, {"ok": True, "results": results})
        except Exception:
            try:
                self.send_json(500, {"ok": False, "error": "internal"})
            except Exception:
                pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
