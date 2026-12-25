"""Conversations that an ordinary HTTP client cannot hold: raw TLS handshakes, a WebSocket opening and HTTP/2 (which gRPC needs).
Everything goes through ScopeGuard, one connection at a time, with fixed harmless content. Bytes that a server leaks are counted, never stored."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import socket
import ssl
import struct
from urllib.parse import urlparse


def _open(host, port, tls=None, timeout=4.0):
    s = socket.create_connection((host, port), timeout=timeout)
    return tls.wrap_socket(s, server_hostname=host) if tls else s


def _read(s, want=200_000, wait=1.5) -> bytes:
    s.settimeout(wait)
    got = b""
    try:
        while len(got) < want and (b := s.recv(65536)):
            got += b
    except OSError:
        pass
    return got


def lax() -> ssl.SSLContext:
    c = ssl.create_default_context()
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    return c


async def _go(aud, fn, *a):
    aud.g.check_url(aud.base + "/", "raw connection")
    await aud.g.throttle()
    try:
        return await asyncio.to_thread(fn, *a)
    except (OSError, ssl.SSLError, ValueError, IndexError, struct.error):
        return None


def where(aud) -> tuple[str, int, bool]:
    p = urlparse(aud.base)
    return p.hostname, p.port or (443 if p.scheme == "https" else 80), p.scheme == "https"


# ------------------------------------------------------------------ TLS
def _record(kind: int, body: bytes, ver=b"\x03\x01") -> bytes:
    return bytes([kind]) + ver + struct.pack(">H", len(body)) + body


def client_hello(host: str, suites: list[int], heartbeat=False) -> bytes:
    vec = lambda b, n=2: len(b).to_bytes(n, "big") + b      # noqa: E731
    ext = struct.pack(">H", 0) + vec(vec(b"\x00" + vec(host.encode()))) if not re.fullmatch(r"[\d.]+", host) else b""
    ext += struct.pack(">H", 13) + vec(vec(b"".join(struct.pack(">H", x) for x in (0x0401, 0x0403, 0x0501, 0x0601, 0x0201, 0x0804))))
    ext += struct.pack(">H", 10) + vec(vec(struct.pack(">HHH", 23, 24, 29))) + struct.pack(">H", 11) + vec(b"\x01\x00")
    if heartbeat:
        ext += struct.pack(">H", 15) + vec(b"\x01")
    body = b"\x03\x03" + os.urandom(32) + b"\x00" + vec(b"".join(struct.pack(">H", s) for s in suites)) + b"\x01\x00" + vec(ext)
    return _record(22, b"\x01" + vec(body, 3))


def _records(data: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i + 5 <= len(data):
        n = struct.unpack(">H", data[i + 3:i + 5])[0]
        out.append((data[i], data[i + 5:i + 5 + n]))
        i += 5 + n
    return out


def _dh_bits(host, port) -> int:
    with _open(host, port) as s:
        s.sendall(client_hello(host, [0x009F, 0x009E, 0x006B, 0x0067, 0x0039, 0x0033, 0x0016]))
        hs = b"".join(b for k, b in _records(_read(s)) if k == 22)
    i = 0
    while i + 4 <= len(hs):
        n = int.from_bytes(hs[i + 1:i + 4], "big")
        if hs[i] == 12:                                           # ServerKeyExchange starts with the prime
            ln = struct.unpack(">H", hs[i + 4:i + 6])[0]
            return int.from_bytes(hs[i + 6:i + 6 + ln], "big").bit_length()
        i += 4 + n
    return 0


def _heartbleed(host, port) -> int:
    """A heartbeat of one byte that claims to hold 64. A healthy server stays silent; a vulnerable one returns bytes it was never sent."""
    with _open(host, port) as s:
        s.sendall(client_hello(host, [0xC02F, 0xC030, 0xC013, 0xC014, 0x002F, 0x0035, 0x000A], heartbeat=True))
        first = _read(s, wait=1.0)
        if not any(k == 22 for k, _ in _records(first)):
            return 0
        s.sendall(_record(24, b"\x01" + struct.pack(">H", 64) + b"A", b"\x03\x02"))
        return max((len(b) for k, b in _records(_read(s, wait=1.0)) if k == 24 and b[:1] == b"\x02"), default=0)


def _sslv2(host, port) -> bool:
    ciphers = b"\x01\x00\x80\x07\x00\xc0\x05\x00\x80\x03\x00\x80\x06\x00\x40\x02\x00\x80\x04\x00\x80"
    body = b"\x01\x00\x02" + struct.pack(">HHH", len(ciphers), 0, 16) + ciphers + os.urandom(16)
    with _open(host, port) as s:
        s.sendall(struct.pack(">H", 0x8000 | len(body)) + body)
        r = _read(s, wait=1.0)
    return len(r) > 7 and bool(r[0] & 0x80) and r[2] == 4 and r[5:7] == b"\x00\x02"


async def tls_flaws(aud) -> dict:
    h, p, tls = where(aud)
    if not tls:
        return {}
    return {"dh_bits": await _go(aud, _dh_bits, h, p) or 0, "heartbleed": await _go(aud, _heartbleed, h, p) or 0, "sslv2": bool(await _go(aud, _sslv2, h, p))}


# ------------------------------------------------------------------ WebSocket
def _ws(host, port, tls, netloc, path, origin, cookie) -> tuple[int, bytes]:
    with _open(host, port, lax() if tls else None) as s:
        head = [f"GET {path} HTTP/1.1", f"Host: {netloc}", "Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)).decode()]
        head += [f"Origin: {origin}"] if origin else []
        head += [f"Cookie: {cookie}"] if cookie else []
        s.sendall(("\r\n".join(head) + "\r\n\r\n").encode())
        r = _read(s, 4000, 0.8)
    m = re.match(rb"HTTP/1\.1 (\d{3})", r)
    return (int(m.group(1)) if m else 0), r.partition(b"\r\n\r\n")[2]


async def websocket(aud, path, origin="", cookie="") -> tuple[int, bytes]:
    h, p, tls = where(aud)
    return await _go(aud, _ws, h, p, tls, urlparse(aud.base).netloc, path, origin, cookie) or (0, b"")


# ------------------------------------------------------------------ HTTP/2
STATUS = {0x88: 200, 0x89: 204, 0x8A: 206, 0x8B: 304, 0x8C: 400, 0x8D: 404, 0x8E: 500}


def _h2(host, port, tls, headers, body) -> dict:
    """One request on one HTTP/2 connection. Header names and values are sent in the plain (uncompressed) form."""
    ctx = None
    if tls:
        ctx = lax()
        ctx.set_alpn_protocols(["h2"])
    frame = lambda k, f, sid, b: len(b).to_bytes(3, "big") + bytes([k, f]) + sid.to_bytes(4, "big") + b      # noqa: E731
    block = b""
    for k, v in headers:
        k, v = k.encode(), v.encode()
        if len(k) > 126 or len(v) > 126:
            raise ValueError("header too long")
        block += b"\x00" + bytes([len(k)]) + k + bytes([len(v)]) + v
    with _open(host, port, ctx) as s:
        if tls and s.selected_alpn_protocol() != "h2":
            return {}
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"") + frame(1, 4 if body is not None else 5, 1, block) + (frame(0, 1, 1, body) if body is not None else b""))
        got = _read(s, wait=1.0)
    out, i = {"status": 0, "data": b"", "settings": False}, 0
    while i + 9 <= len(got):
        n, k, sid = int.from_bytes(got[i:i + 3], "big"), got[i + 3], int.from_bytes(got[i + 5:i + 9], "big") & 0x7FFFFFFF
        b = got[i + 9:i + 9 + n]
        if k == 4:
            out["settings"] = True
        elif k == 1 and sid == 1 and not out["status"]:
            while b and 0x20 <= b[0] < 0x40:                       # a table-size note can stand in front
                b = b[1:]
            out["status"] = STATUS.get(b[0], 0) if b else 0
        elif k == 0 and sid == 1:
            out["data"] += b
        i += 9 + n
    return out if out["settings"] else {}


async def http2(aud, headers, body=None) -> dict:
    h, p, tls = where(aud)
    return await _go(aud, _h2, h, p, tls, headers, body) or {}


async def grpc(aud, path: str, message: bytes) -> dict:
    _, _, tls = where(aud)
    return await http2(aud, [(":method", "POST"), (":scheme", "https" if tls else "http"), (":path", path), (":authority", urlparse(aud.base).netloc), ("content-type", "application/grpc"), ("te", "trailers")], b"\x00" + struct.pack(">I", len(message)) + message)


def fields(b: bytes) -> list[tuple[int, object]]:
    """The fields of one protobuf message, without a schema."""
    out, i = [], 0

    def num():
        nonlocal i
        v = shift = 0
        while True:
            c = b[i]
            i += 1
            v |= (c & 127) << shift
            shift += 7
            if c < 128:
                return v
    try:
        while i < len(b):
            key = num()
            kind = key & 7
            if kind == 0:
                out.append((key >> 3, num()))
            elif kind == 2:
                n = num()
                out.append((key >> 3, b[i:i + n]))
                i += n
            elif kind in (1, 5):
                i += 8 if kind == 1 else 4
            else:
                break
    except IndexError:
        pass
    return out


def messages(data: bytes) -> list[bytes]:
    out, i = [], 0
    while i + 5 <= len(data):
        n = struct.unpack(">I", data[i + 1:i + 5])[0]
        out.append(data[i + 5:i + 5 + n])
        i += 5 + n
    return out


def text(field: int, value: str) -> bytes:
    return bytes([field << 3 | 2, len(value)]) + value.encode()


def rocketmq_version(host: str, port: int) -> str:
    """Asks an Apache RocketMQ broker for its status (request 28, read-only) and returns the version it names, or an empty text."""
    head = json.dumps({"code": 28, "flag": 0, "language": "JAVA", "opaque": 1, "serializeTypeCurrentRPC": "JSON", "version": 395}).encode()
    try:
        with _open(host, port) as s:
            s.sendall(struct.pack(">II", len(head) + 4, len(head)) + head)
            data = _read(s)
    except OSError:
        return ""
    m = re.search(rb'"brokerVersionDesc"\s*:\s*"V(\d+)_(\d+)_(\d+)', data)
    return ".".join(x.decode() for x in m.groups()) if m else ""
