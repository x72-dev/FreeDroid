"""360-degree tests for native MCP OAuth 2.1 + PKCE + Dynamic Client Registration (RFC 9728 / 8414 / 7591 / 8252)."""
from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from freehand import mcp, server
from freehand.runtime import mcp_oauth


def _start_mock_oauth_mcp_server():
    """Spin up a real loopback OAuth 2.1 + DCR + Streamable HTTP MCP server."""
    state: dict = {
        "registered_clients": {},
        "valid_access_tokens": set(),
        "refresh_tokens": {},
        "pkce_challenges": {},
        "refresh_count": 0,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _origin(self) -> str:
            return f"http://127.0.0.1:{self.server.server_address[1]}"

        def _json(self, code: int, payload: dict, extra_headers: dict | None = None):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            origin = self._origin()
            if self.path == "/.well-known/oauth-protected-resource":
                return self._json(200, {
                    "resource": f"{origin}/mcp",
                    "authorization_servers": [origin],
                    "scopes_supported": ["mcp:read", "mcp:write"],
                })
            if self.path == "/.well-known/oauth-authorization-server":
                return self._json(200, {
                    "issuer": origin,
                    "authorization_endpoint": f"{origin}/oauth/authorize",
                    "token_endpoint": f"{origin}/oauth/token",
                    "registration_endpoint": f"{origin}/oauth/register",
                    "code_challenge_methods_supported": ["S256"],
                })
            self._json(404, {"error": "not_found"})

        def do_POST(self):
            origin = self._origin()
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode("utf-8") if n else ""

            if self.path == "/oauth/register":
                body = json.loads(raw)
                assert body["token_endpoint_auth_method"] == "none"
                assert body["redirect_uris"] and body["redirect_uris"][0].startswith("http://127.0.0.1:")
                cid = f"dyn_client_{len(state['registered_clients']) + 1}"
                state["registered_clients"][cid] = body
                return self._json(201, {"client_id": cid, "client_name": body["client_name"]})

            if self.path == "/oauth/token":
                form = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
                grant = form.get("grant_type")
                if grant == "authorization_code":
                    code = form["code"]
                    verifier = form["code_verifier"]
                    expected_challenge = state["pkce_challenges"].get(code)
                    computed = base64.urlsafe_b64encode(
                        hashlib.sha256(verifier.encode("ascii")).digest()
                    ).rstrip(b"=").decode("ascii")
                    if not expected_challenge or computed != expected_challenge:
                        return self._json(400, {"error": "invalid_grant", "error_description": "PKCE mismatch"})
                    acc = "tok_access_initial_032"
                    ref = "tok_refresh_v1_032"
                    state["valid_access_tokens"].add(acc)
                    state["refresh_tokens"][ref] = form["client_id"]
                    return self._json(200, {
                        "access_token": acc,
                        "refresh_token": ref,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    })
                if grant == "refresh_token":
                    ref = form.get("refresh_token", "")
                    if ref not in state["refresh_tokens"]:
                        return self._json(400, {"error": "invalid_grant"})
                    state["refresh_count"] += 1
                    new_acc = f"tok_access_refreshed_{state['refresh_count']}"
                    new_ref = f"tok_refresh_rotated_{state['refresh_count']}"
                    state["valid_access_tokens"].add(new_acc)
                    state["refresh_tokens"].pop(ref, None)
                    state["refresh_tokens"][new_ref] = form["client_id"]
                    return self._json(200, {
                        "access_token": new_acc,
                        "refresh_token": new_ref,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    })
                return self._json(400, {"error": "unsupported_grant_type"})

            if self.path == "/mcp":
                auth_hdr = self.headers.get("Authorization") or ""
                tok = auth_hdr[7:].strip() if auth_hdr.startswith("Bearer ") else ""
                if tok not in state["valid_access_tokens"]:
                    return self._json(
                        401,
                        {"error": "unauthorized"},
                        extra_headers={
                            "WWW-Authenticate": f'Bearer resource_metadata="{origin}/.well-known/oauth-protected-resource"'
                        },
                    )
                msg = json.loads(raw)
                method = msg.get("method")
                mid = msg.get("id")
                if method == "initialize":
                    return self._json(200, {
                        "jsonrpc": "2.0",
                        "id": mid,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "mock-oauth-mcp", "version": "1.0"},
                        },
                    })
                if method == "notifications/initialized":
                    self.send_response(202)
                    self.end_headers()
                    return
                if method == "tools/list":
                    return self._json(200, {
                        "jsonrpc": "2.0",
                        "id": mid,
                        "result": {
                            "tools": [
                                {"name": "search_docs", "description": "Search workspace docs", "inputSchema": {"type": "object"}},
                                {"name": "create_issue", "description": "Create an issue", "inputSchema": {"type": "object"}},
                            ]
                        },
                    })
                return self._json(200, {"jsonrpc": "2.0", "id": mid, "result": {}})

            self._json(404, {"error": "not_found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, f"http://127.0.0.1:{port}", state


def test_full_mcp_oauth_pkce_dcr_and_auto_refresh(tmp_path, monkeypatch):
    monkeypatch.setenv("FREEHAND_HOME", str(tmp_path))
    monkeypatch.delenv("FREEHAND_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEHAND_MOBILE_ANDROID", raising=False)

    mock_srv, base_url, state = _start_mock_oauth_mcp_server()
    try:
        # 1. Start OAuth 2.1 + DCR flow
        started = mcp_oauth.start_oauth("custom-docs", mcp_url=f"{base_url}/mcp", name="Custom Docs")
        auth_url = started["auth_url"]
        parsed = urllib.parse.urlparse(auth_url)
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        assert qs["response_type"] == "code"
        assert qs["code_challenge_method"] == "S256"
        assert qs["resource"] == f"{base_url}/mcp"
        assert qs["redirect_uri"].startswith("http://127.0.0.1:")

        # Record the PKCE challenge on the mock auth server for authorization code issuance
        auth_code = "code_one_time_xyz"
        state["pkce_challenges"][auth_code] = qs["code_challenge"]

        # 2. Verify CSRF protection: wrong state must be rejected (HTTP 400)
        bad_cb = f"{qs['redirect_uri']}?code={auth_code}&state=wrong_state"
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(bad_cb, timeout=5)
        assert exc.value.code == 400

        # Restart fresh flow since bad callback ended the first attempt
        started = mcp_oauth.start_oauth("custom-docs", mcp_url=f"{base_url}/mcp", name="Custom Docs")
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(started["auth_url"]).query).items()}
        state["pkce_challenges"][auth_code] = qs["code_challenge"]

        # 3. Complete valid OAuth callback -> exchanges code + PKCE verifier, returns freedroid:// deep-link
        good_cb = f"{qs['redirect_uri']}?code={auth_code}&state={urllib.parse.quote(qs['state'])}"
        with urllib.request.urlopen(good_cb, timeout=5) as resp:
            html_body = resp.read().decode("utf-8")
        assert resp.status == 200
        assert "freedroid://auth-callback?source=mcp_oauth&connector=custom-docs&status=ok" in html_body

        # 4. Zero-Key-Exposure: mcp_oauth.json must NEVER hold plaintext tokens
        meta_raw = (tmp_path / "mcp_oauth.json").read_text(encoding="utf-8")
        assert "tok_access_initial_032" not in meta_raw
        assert "tok_refresh_v1_032" not in meta_raw

        # 5. Connected server automatically merges into mcp.servers() and fetches tools with Bearer token
        specs = mcp.servers({})
        assert "custom-docs" in specs
        with mcp.Client("custom-docs", specs["custom-docs"]) as client:
            found_tools = client.tools()
        assert [t["name"] for t in found_tools] == ["search_docs", "create_issue"]

        # 6. Simulate expired access token -> HTTP 401 -> mcp.Http auto-refreshes via rotating refresh_token!
        state["valid_access_tokens"].discard("tok_access_initial_032")
        with mcp.Client("custom-docs", specs["custom-docs"]) as client:
            found_tools_after_refresh = client.tools()
        assert len(found_tools_after_refresh) == 2
        assert state["refresh_count"] == 1
        assert mcp_oauth.get_valid_access_token("custom-docs") == "tok_access_refreshed_1"

        # 7. Disconnect removes tokens & server cleanly
        mcp_oauth.disconnect("custom-docs")
        assert "custom-docs" not in mcp.servers({})
        assert mcp_oauth.get_valid_access_token("custom-docs") is None
    finally:
        mock_srv.shutdown()
        mock_srv.server_close()


def test_mcp_oauth_android_keystore_vault_storage(tmp_path, monkeypatch):
    vault_store: dict[str, str] = {}
    vault_token = "vault-oauth-token-032"

    class VaultHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _auth(self):
            return self.headers.get("X-Freehand-Vault-Token") == vault_token

        def do_GET(self):
            if not self._auth():
                self.send_response(403)
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"api_keys": dict(vault_store)}).encode())

        def do_POST(self):
            if not self._auth():
                self.send_response(403)
                self.end_headers()
                return
            n = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(n).decode())
            if data.get("value"):
                vault_store[data["name"]] = data["value"]
            else:
                vault_store.pop(data["name"], None)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

    vh = ThreadingHTTPServer(("127.0.0.1", 0), VaultHandler)
    vport = vh.server_address[1]
    threading.Thread(target=vh.serve_forever, daemon=True).start()

    monkeypatch.setenv("FREEHAND_HOME", str(tmp_path))
    monkeypatch.setenv("FREEHAND_MOBILE_VAULT_URL", f"http://127.0.0.1:{vport}")
    monkeypatch.setenv("FREEHAND_MOBILE_VAULT_TOKEN", vault_token)
    monkeypatch.setenv("FREEHAND_MOBILE_ANDROID", "1")

    try:
        mcp_oauth._save_secret_bundle("linear", {
            "access_token": "lin_vault_access_secret",
            "refresh_token": "lin_vault_refresh_secret",
            "expires_at": int(time.time()) + 3600,
        })
        assert "MCP_OAUTH_LINEAR" in vault_store
        assert not (tmp_path / "mcp_oauth_tokens.json").exists()
        assert mcp_oauth.get_valid_access_token("linear") == "lin_vault_access_secret"

        mcp_oauth.disconnect("linear")
        assert "MCP_OAUTH_LINEAR" not in vault_store
    finally:
        vh.shutdown()
        vh.server_close()


def test_live_http_oauth_mcp_api_auth_and_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setenv("FREEHAND_HOME", str(tmp_path))
    monkeypatch.delenv("FREEHAND_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEHAND_MOBILE_ANDROID", raising=False)

    mock_srv, base_url, state = _start_mock_oauth_mcp_server()
    httpd, hub = server.make_server(tmp_path, 0)
    token = hub.token
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    api_base = f"http://127.0.0.1:{port}"
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    try:
        # 1. Unauthenticated request rejected
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"{api_base}/api/oauth-mcp/list", timeout=3)
        assert exc.value.code in (401, 403)

        # 2. List returns all 10 official connectors
        req = urllib.request.Request(f"{api_base}/api/oauth-mcp/list", headers=headers)
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        assert len(data["connectors"]) == 9
        assert {c["id"] for c in data["connectors"]} >= {"notion", "linear", "vercel", "supabase", "atlassian", "figma", "sentry"}

        # 3. Connect custom OAuth MCP via HTTP API + complete browser callback + live test
        body = json.dumps({"id": "demo-mcp", "name": "Demo MCP", "url": f"{base_url}/mcp"}).encode("utf-8")
        req = urllib.request.Request(f"{api_base}/api/oauth-mcp/connect", data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            started = json.loads(resp.read().decode("utf-8"))
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(started["auth_url"]).query).items()}
        state["pkce_challenges"]["code_http_1"] = qs["code_challenge"]
        urllib.request.urlopen(f"{qs['redirect_uri']}?code=code_http_1&state={urllib.parse.quote(qs['state'])}", timeout=5).read()

        # 4. Live test endpoint verifies tool discovery
        test_req = urllib.request.Request(
            f"{api_base}/api/oauth-mcp/test",
            data=json.dumps({"id": "demo-mcp"}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(test_req, timeout=5) as resp:
            tres = json.loads(resp.read().decode("utf-8"))
        assert tres["ok"] is True and tres["tools"] == 2

        # 5. Toggle pause & disconnect
        tog_req = urllib.request.Request(
            f"{api_base}/api/oauth-mcp/toggle",
            data=json.dumps({"id": "demo-mcp", "enabled": False}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(tog_req, timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["enabled"] is False

        disc_req = urllib.request.Request(
            f"{api_base}/api/oauth-mcp/disconnect",
            data=json.dumps({"id": "demo-mcp"}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(disc_req, timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["connected"] is False
    finally:
        httpd.shutdown()
        httpd.server_close()
        mock_srv.shutdown()
        mock_srv.server_close()
