"""Tests for FreeDroid Connectors Hub (10 built-in services, Zero-Key-Exposure, PRoot terminal networking)."""
from __future__ import annotations

import json
import os
from unittest import mock

import pytest

from freehand.runtime import agent, connectors, mobile_sandbox


def test_all_10_builtin_connectors_registered():
    expected = {
        "github", "google_workspace", "notion", "slack", "linear",
        "jira", "vercel", "supabase", "postgres", "shopify",
    }
    assert set(connectors.CONNECTOR_SPECS.keys()) == expected
    names = [t["name"] for t in agent.TOOLS]
    assert "connector" in names
    assert agent.invalid_arguments("connector", {}) is not None
    assert agent.invalid_arguments("connector", {"name": "github", "action": "list_repos"}) is None


def test_connector_secrets_never_leak_to_state_or_ui(tmp_path, monkeypatch):
    monkeypatch.setenv("FREEHAND_HOME", str(tmp_path))
    monkeypatch.delenv("FREEHAND_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEHAND_MOBILE_ANDROID", raising=False)

    saved = connectors.save_connector("shopify", {
        "shop_domain": "demo-store.myshopify.com",
        "access_token": "shpat_supersecret123456",
    })
    assert saved["configured"] is True
    assert saved["enabled"] is True

    # connectors.json must NEVER contain the plaintext secret
    state_raw = (tmp_path / "connectors.json").read_text(encoding="utf-8")
    assert "shpat_supersecret123456" not in state_raw

    # list_connectors() must NEVER return plaintext secrets
    listing_raw = json.dumps(connectors.list_connectors())
    assert "shpat_supersecret123456" not in listing_raw
    tok_field = next(f for f in saved["fields"] if f["key"] == "access_token")
    assert tok_field["has_value"] is True
    assert tok_field["value"] == ""
    assert "••••" in tok_field["masked"]

    # context_block() lists only enabled connectors
    ctx = connectors.context_block()
    assert "shopify (Shopify)" in ctx
    assert "github (GitHub)" not in ctx

    # Disconnect removes secret cleanly
    disc = connectors.disconnect_connector("shopify")
    assert disc["configured"] is False
    assert disc["enabled"] is False
    assert connectors.context_block() == ""


def test_connector_dispatch_and_postgres_readonly_guard(tmp_path, monkeypatch):
    monkeypatch.setenv("FREEHAND_HOME", str(tmp_path))
    monkeypatch.delenv("FREEHAND_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEHAND_MOBILE_ANDROID", raising=False)

    connectors.save_connector("github", {"token": "ghp_testtoken999", "default_owner": "x72-dev"})
    with mock.patch.object(connectors, "_api_json", return_value=[{"full_name": "x72-dev/FreeDroid", "private": False, "html_url": "https://github.com/x72-dev/FreeDroid"}]):
        out = connectors.call_connector("github", "list_repos", {})
    assert "x72-dev/FreeDroid" in out

    connectors.save_connector("postgres", {
        "connection_url": "postgresql://u:p@db.example.com:5432/app?sslmode=require",
        "read_only": "true",
    })
    blocked = connectors.call_connector("postgres", "query", {"sql": "DROP TABLE users;"})
    assert "read-only mode" in blocked


def test_proot_network_setup_configures_ipv6_dns_hosts_and_ca_bundle(tmp_path, monkeypatch):
    fake_proot = tmp_path / "libproot.so"
    fake_proot.write_bytes(b"proot")
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin" / "sh").write_bytes(b"sh")

    monkeypatch.setenv("FREEHAND_PROOT_BIN", str(fake_proot))
    monkeypatch.setenv("FREEHAND_PROOT_ROOTFS", str(rootfs))

    env = mobile_sandbox.scrub_sandbox_env({"PATH": "/usr/bin", "GITHUB_TOKEN": "secret123"})
    assert "GITHUB_TOKEN" not in env
    resolv = (rootfs / "etc" / "resolv.conf").read_text(encoding="utf-8")
    assert "1.1.1.1" in resolv and "2606:4700:4700::1111" in resolv
    hosts = (rootfs / "etc" / "hosts").read_text(encoding="utf-8")
    assert "127.0.0.1 localhost" in hosts
    ca = rootfs / "etc" / "ssl" / "certs" / "ca-certificates.crt"
    if ca.is_file():
        assert env.get("SSL_CERT_FILE") == "/etc/ssl/certs/ca-certificates.crt"
        assert env.get("CURL_CA_BUNDLE") == "/etc/ssl/certs/ca-certificates.crt"
        assert env.get("GIT_SSL_CAINFO") == "/etc/ssl/certs/ca-certificates.crt"


def test_postgres_readonly_sql_bypass_hardening(tmp_path, monkeypatch):
    monkeypatch.setenv("FREEHAND_HOME", str(tmp_path))
    monkeypatch.delenv("FREEHAND_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEHAND_MOBILE_ANDROID", raising=False)

    connectors.save_connector("postgres", {
        "connection_url": "postgresql://u:p@127.0.0.1:5432/app?sslmode=disable",
        "read_only": "true",
    })

    attacks = [
        "SELECT 1; DROP TABLE users;",
        "/* harmless */ DELETE FROM users",
        "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
        "-- comment\nUPDATE users SET role='admin'",
        "SELECT 1; SELECT 2",
        "INSERT INTO logs VALUES (1)",
        "TRUNCATE users",
    ]
    for sql in attacks:
        out = connectors.call_connector("postgres", "query", {"sql": sql})
        assert "read-only mode" in out, f"Bypass not blocked: {sql} -> {out}"

    # String literals containing write keywords must still be allowed
    connectors._assert_readonly_sql("SELECT 'DELETE ok' AS msg;")


def test_postgres_wire_protocol_md5_and_readonly_transaction(tmp_path, monkeypatch):
    import hashlib
    import socket
    import struct
    import threading

    monkeypatch.setenv("FREEHAND_HOME", str(tmp_path))
    monkeypatch.delenv("FREEHAND_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEHAND_MOBILE_ANDROID", raising=False)

    salt = b"\x11\x22\x33\x44"
    received_queries: list[str] = []

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _recv_exact(conn, n):
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf

    def _serve():
        conn, _ = srv.accept()
        try:
            # Startup packet
            plen = struct.unpack("!I", _recv_exact(conn, 4))[0]
            _recv_exact(conn, plen - 4)
            # AuthMD5Password (type 'R', len 12, code 5, 4-byte salt)
            conn.sendall(b"R" + struct.pack("!II", 12, 5) + salt)
            # Read PasswordMessage ('p')
            mtype = _recv_exact(conn, 1)
            assert mtype == b"p"
            mlen = struct.unpack("!I", _recv_exact(conn, 4))[0]
            pw = _recv_exact(conn, mlen - 4).rstrip(b"\x00").decode("ascii")
            inner = hashlib.md5(b"secretpass" + b"alice").hexdigest().encode("ascii")
            expected = "md5" + hashlib.md5(inner + salt).hexdigest()
            assert pw == expected
            # AuthOk + ReadyForQuery
            conn.sendall(b"R" + struct.pack("!II", 8, 0))
            conn.sendall(b"Z" + struct.pack("!I", 5) + b"I")

            # Serve queries until Terminate ('X')
            while True:
                t = conn.recv(1)
                if not t or t == b"X":
                    break
                ql = struct.unpack("!I", _recv_exact(conn, 4))[0]
                payload = _recv_exact(conn, ql - 4)
                if t == b"Q":
                    q = payload.rstrip(b"\x00").decode("utf-8")
                    received_queries.append(q)
                    if "SET TRANSACTION READ ONLY" in q.upper():
                        tag = b"SET\x00"
                        conn.sendall(b"C" + struct.pack("!I", 4 + len(tag)) + tag)
                        conn.sendall(b"Z" + struct.pack("!I", 5) + b"T")
                    else:
                        # RowDescription for 2 columns: id, name
                        cols = b""
                        for name in (b"id", b"name"):
                            cols += name + b"\x00" + struct.pack("!IhIhih", 0, 0, 25, -1, -1, 0)
                        rd = struct.pack("!H", 2) + cols
                        conn.sendall(b"T" + struct.pack("!I", 4 + len(rd)) + rd)
                        # DataRow: ("1", "FreeDroid")
                        vals = [b"1", b"FreeDroid"]
                        dr = struct.pack("!H", len(vals)) + b"".join(struct.pack("!I", len(v)) + v for v in vals)
                        conn.sendall(b"D" + struct.pack("!I", 4 + len(dr)) + dr)
                        tag = b"SELECT 1\x00"
                        conn.sendall(b"C" + struct.pack("!I", 4 + len(tag)) + tag)
                        conn.sendall(b"Z" + struct.pack("!I", 5) + b"T")
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()

    connectors.save_connector("postgres", {
        "connection_url": f"postgresql://alice:secretpass@127.0.0.1:{port}/testdb?sslmode=disable",
        "read_only": "true",
    })
    out = connectors.call_connector("postgres", "query", {"sql": "SELECT id, name FROM items"})
    t.join(timeout=3)
    parsed = json.loads(out)
    assert parsed["columns"] == ["id", "name"]
    assert parsed["rows"] == [["1", "FreeDroid"]]
    assert any("SET TRANSACTION READ ONLY" in q.upper() for q in received_queries)


def test_live_http_connectors_api_auth_and_crud(tmp_path, monkeypatch):
    import threading
    import urllib.error
    import urllib.request
    from freehand import server

    monkeypatch.setenv("FREEHAND_HOME", str(tmp_path))
    monkeypatch.delenv("FREEHAND_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEHAND_MOBILE_ANDROID", raising=False)

    httpd, hub = server.make_server(tmp_path, 0)
    token = hub.token
    port = httpd.server_address[1]
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    try:
        # 1. Unauthenticated request must be rejected
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/api/connectors", timeout=3)
        assert exc_info.value.code in (401, 403)

        # 2. Authenticated GET lists all 10 connectors
        req = urllib.request.Request(f"{base}/api/connectors", headers=headers)
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        assert len(data["connectors"]) == 10

        # 3. Save connector over HTTP; secret must never echo back
        save_body = json.dumps({
            "id": "linear",
            "fields": {"api_key": "lin_api_topsecret999"},
        }).encode("utf-8")
        req = urllib.request.Request(f"{base}/api/connectors/save", data=save_body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=3) as resp:
            raw = resp.read().decode("utf-8")
        assert "lin_api_topsecret999" not in raw
        saved = json.loads(raw)["connector"]
        assert saved["configured"] is True and saved["enabled"] is True

        # 4. Toggle off & disconnect cleanly
        tog_body = json.dumps({"id": "linear", "enabled": False}).encode("utf-8")
        req = urllib.request.Request(f"{base}/api/connectors/toggle", data=tog_body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=3) as resp:
            toggled = json.loads(resp.read().decode("utf-8"))["connector"]
        assert toggled["enabled"] is False

        disc_body = json.dumps({"id": "linear"}).encode("utf-8")
        req = urllib.request.Request(f"{base}/api/connectors/disconnect", data=disc_body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=3) as resp:
            disc = json.loads(resp.read().decode("utf-8"))["connector"]
        assert disc["configured"] is False
    finally:
        httpd.shutdown()
        httpd.server_close()
