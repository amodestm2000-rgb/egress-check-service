# Egress check service

A small authenticated measurement service. It accepts a temporary proxy
configuration and a short list of allowlisted HTTPS measurement URLs, then
returns status, timing, byte-count, and small response bodies as JSON.

## Endpoints

- `GET /health` returns `{"ok": true}`.
- `POST /test` requires the `X-Service-Token` header. The token is supplied
  through the `SERVICE_TOKEN` environment variable and is never stored in
  this repository.

Example request shape:

```json
{
  "proxy": {
    "scheme": "http",
    "host": "edge.example.invalid",
    "port": 8080,
    "username": "temporary-user",
    "password": "temporary-password"
  },
  "requests": [
    {"name": "ip", "url": "https://api.ipify.org?format=json", "timeout": 45}
  ]
}
```

Only the measurement hosts built into `app.py` are accepted.
