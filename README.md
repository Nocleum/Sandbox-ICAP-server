# Sandbox ICAP RESPMOD decrypt server

A deliberately small ICAP/1.0 server for the Positive Technologies Sandbox QA test assignment. It implements only `RESPMOD icap://.../decrypt`, accepts an encapsulated HTTP response, decodes the ICAP chunked body, and decrypts an `ENC1` body with AES-256-GCM when present.

## Implemented scope

- TCP server; defaults to `0.0.0.0:1344` and serves `/decrypt`.
- ICAP/1.0 `RESPMOD` requests with `Encapsulated: res-hdr=0, res-body=N`.
- ICAP chunked request and response bodies, including arbitrary chunk boundaries and TCP partial reads.
- Limited `RESPMOD` Preview flow: a partial preview receives `100 Continue`, then the remaining chunks are read in the same TCP connection.
- `0; ieof` is accepted when the complete body fits into Preview, so no continuation response is sent.
- Binary-safe HTTP bodies (`bytes` only); HTTP `Transfer-Encoding: chunked` is intentionally unsupported, as stated in the assignment.
- `ENC1 | nonce(12) | ciphertext | tag(16)` parsing and AES-256-GCM decryption with the assignment's 32-byte test key and no AAD.
- Original HTTP status line and non-`Content-Length` headers are preserved. `Content-Length` is changed only after successful decryption.
- ICAP `ISTag` in successful and error responses.
- Invalid/truncated ENC1 containers and failed GCM authentication return an ICAP 4xx response. A failed connection does not stop the listener from accepting later connections.
- Configurable body/header limits and per-connection timeout.

Out of scope: `OPTIONS`, `REQMOD`, `204 No Content`, persistent connections, general chunk extensions other than Preview `ieof`, TLS, and concurrency. One request is handled per TCP connection; the connection is then closed.

## Requirements

- Python 3.10+
- `cryptography` (see `requirements.txt`)
- `pytest` for tests (see `requirements-dev.txt`)

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install -r requirements-dev.txt
python -m sandbox_icap
```

The server listens on `0.0.0.0:1344` by default. Options:

```bash
python -m sandbox_icap --host 127.0.0.1 --port 1344
python -m sandbox_icap --port 1345 --socket-timeout 5 --max-body-size 1048576 --log-level DEBUG
```

You can also use the installed entry point:

```bash
sandbox-icap --host 0.0.0.0 --port 1344
```

## Run tests

```bash
python -m pip install -r requirements-dev.txt
pytest
```

The integration tests start the server on an OS-assigned local TCP port, connect with a real TCP socket, send ICAP requests, read the ICAP responses, and shut the server down automatically. No manually started server or fixed test port is required.

## Run with Docker

Build the image:

```bash
docker build -t sandbox-icap-decrypt .
```

Run the server with the port mapping requested in the assignment:

```bash
docker run --rm -p 1344:1344 sandbox-icap-decrypt
```

The container listens on `0.0.0.0:1344`.

## Protocol outline

Request layout:

```text
RESPMOD icap://host:1344/decrypt ICAP/1.0\r\n
Encapsulated: res-hdr=0, res-body=N\r\n
\r\n
<exactly N bytes of encapsulated HTTP response headers>
<ICAP chunked body>
```

The encapsulated HTTP response must include exactly one `Content-Length` header. Its value must match the body length reconstructed from ICAP chunks. The response body is not decoded as text.

For Preview, the client can send `Preview: N` and at most `N` body bytes, followed by a zero chunk. When the body is incomplete and the zero chunk does not carry `ieof`, the server sends `ICAP/1.0 100 Continue` before reading the remaining chunked body. If the complete body fits into Preview, the client can terminate it with `0; ieof` and the server processes it without sending `100 Continue`.

For an encrypted body, the container is:

```text
+---------+----------+----------------+---------+
| ENC1    | nonce    | ciphertext     | tag     |
| 4 bytes | 12 bytes | N bytes        | 16 bytes|
+---------+----------+----------------+---------+
```

`cryptography`'s `AESGCM.decrypt()` receives the nonce and `ciphertext || tag`; AAD is `None`. A successful decryption replaces the HTTP body and updates `Content-Length`.

## Project layout

```text
sandbox_icap/
  __init__.py          Public package exports
  __main__.py          CLI entry point
  crypto.py            ENC1 and AES-256-GCM handling
  errors.py            Protocol/domain exceptions
  http_message.py      Encapsulated HTTP response header validation
  icap_protocol.py     ICAP request parsing and response serialization
  server.py            TCP listener and connection lifecycle
  stream.py            Buffered exact/delimiter TCP reads
tests/
  conftest.py          Isolated TCP server fixture
  helpers.py           Test-side request/container helpers
  test_crypto.py       Crypto unit tests
  test_server_integration.py  Real-TCP integration tests
Dockerfile
pyproject.toml
requirements*.txt
README.md
```

## Notes

- The key in `sandbox_icap/crypto.py` is the fixed test key provided by the assignment. It is not safe for a real deployment. A production service should load secrets from a secret manager or protected environment configuration and should use a proper key rotation policy.
- This implementation buffers each complete HTTP body in memory because the assignment does not require production-scale streaming. The default limit is 64 MiB and can be changed with `--max-body-size`.
- This repository is a focused implementation of the stated subset, not a general-purpose ICAP server.
