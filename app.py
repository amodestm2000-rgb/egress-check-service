#!/usr/bin/env python3
"""Authenticated egress measurement helper.

The caller supplies a temporary HTTP(S) proxy and one of a small allowlist of
measurement URLs.  The service returns status, timing, byte count and (for
small responses) the response body.  It intentionally does not log request
bodies, proxy credentials, or destination details.
"""

import hmac
import json
import os
import re
import subprocess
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

    proxy_url = f"{proxy.get('scheme', 'http')}://{proxy['host']}:{proxy['port']}"
    command = [
        "curl",
        "--silent",
        "--show-error",
        "--max-time",
        str(timeout),
        "--proxy",
        proxy_url,
        "--proxy-user",
        f"{proxy.get('username', '')}:{proxy.get('password', '')}",
        "--output",
        "/dev/null" if discard_body else "-",
        "--write-out",
        "\n__MEASURE__%{http_code} %{size_download} %{speed_download} %{time_total}",
        url,
    ]
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout + 10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "name": name,
            "ok": False,
            "error": "timeout",
            "elapsed_ms": round((time.monotonic() - started) * 1000),
        }

    stdout = completed.stdout or b""
    marker = b"\n__MEASURE__"
    body = stdout
    metrics = None
    if marker in stdout:
        body, raw_metrics = stdout.rsplit(marker, 1)
        try:
            status, size, speed, total = raw_metrics.decode("ascii").split()
            metrics = {
                "status": int(status),
                "bytes": int(float(size)),
                "speed_bytes_per_second": float(speed),
                "curl_time_seconds": float(total),
            }
        except Exception:
            metrics = None

    result = {
        "name": name,
        "ok": completed.returncode == 0 and metrics is not None,
        "curl_exit": completed.returncode,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }
    if metrics:
        result.update(metrics)
    if not discard_body:
        result["body"] = body[:MAX_RESPONSE_BYTES].decode("utf-8", "replace")
        result["body_truncated"] = len(body) > MAX_RESPONSE_BYTES
    if completed.returncode != 0:
        # Curl diagnostics can contain endpoint details; return only its code.
        result["error"] = "curl_failed"
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "egress-check/1.0"

    def log_message(self, format, *args):
        # Avoid access logs that could reveal operational metadata.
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


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
