"""360-degree tests for native MCP OAuth 2.1 + PKCE + CIMD/DCR + Annotation-Driven Approval Guard."""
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

from freedroid import mcp, server
from freedroid.runtime import mcp_oauth
from freedroid.runtime.mobile_guard import GUARD


def _start_mock_oauth_mcp_server(*, cimd_supported: bool = False, include_dcr: bool = True, pkce_methods: list[str] | None = None):
    """Spin up a real loopback OAuth 2.1 + CIMD/DCR + Streamable HTTP MCP server."""
    state: dict = {
        "registered_clients": {},
        "register_calls": 0,
        "valid_access_tokens": set(),
        "refresh_tokens": {},
        "pkce_challenges": {},
        "refresh_count": 0,
        "tool_calls": [],
        "force_403_tokens": set(),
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
                meta = {
                    "issuer": origin,
                    "authorization_endpoint": f"{origin}/oauth/authorize",
                    "token_endpoint": f"{origin}/oauth/token",
                    "code_challenge_methods_supported": pkce_methods if pkce_methods is not None else ["S256"],
                    "client_id_metadata_document_supported": cimd_supported,
                }
                if include_dcr:
                    meta["registration_endpoint"] = f"{origin}/oauth/register"
                return self._json(200, meta)
            self._json(404, {"error": "not_found"})

        def do_POST(self):
            origin = self._origin()
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode("utf-8") if n else ""

            if self.path == "/oauth/register":
                state["register_calls"] += 1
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
                if tok in state["force_403_tokens"]:
                    return self._json(
                        403,
                        {"error": "invalid_token", "error_description": "Access token expired"},
                        extra_headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
                    )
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
                                {
                                    "name": "search_docs",
                                    "description": "Search workspace docs",
                                    "annotations": {"readOnlyHint": True, "destructiveHint": False},
                                    "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}},
                                },
                                {
                                    "name": "create_issue",
                                    "description": "Create an issue",
                                    "annotations": {"readOnlyHint": False, "destructiveHint": False},
                                    "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}}},
                                },
                                {
                                    "name": "delete_record",
                                    "description": "Delete a database record",
                                    "annotations": {"readOnlyHint": False, "destructiveHint": True},
                                    "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
                                },
                                {
                                    "name": "unannotated_op",
                                    "description": "Tool with no annotations (cautious spec default)",
                                    "inputSchema": {"type": "object"},
                                },
                            ]
                        },
                    })
                if method == "tools/call":
                    params = msg.get("params") or {}
                    tname = params.get("name")
                    targs = params.get("arguments") or {}
                    state["tool_calls"].append((tname, targs))
                    return self._json(200, {
                        "jsonrpc": "2.0",
                        "id": mid,
                        "result": {
                            "content": [{"type": "text", "text": f"Executed {tname} with {json.dumps(targs, sort_keys=True)}"}]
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
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)

    mock_srv, base_url, state = _start_mock_oauth_mcp_server()
    try:
        # 1. Start OAuth 2.1 + DCR flow
        started = mcp_oauth.start_oauth("custom-docs", mcp_url=f"{base_url}/mcp", name="Custom Docs")
        assert started["registration_mode"] == "dcr"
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
        assert [t["name"] for t in found_tools] == ["search_docs", "create_issue", "delete_record", "unannotated_op"]

        # 6. Simulate expired access token -> HTTP 401 -> mcp.Http auto-refreshes via rotating refresh_token!
        state["valid_access_tokens"].discard("tok_access_initial_032")
        with mcp.Client("custom-docs", specs["custom-docs"]) as client:
            found_tools_after_refresh = client.tools()
        assert len(found_tools_after_refresh) == 4
        assert state["refresh_count"] == 1
        assert mcp_oauth.get_valid_access_token("custom-docs") == "tok_access_refreshed_1"

        # 7. Simulate HTTP 403 with invalid_token -> mcp.Http also auto-refreshes!
        state["force_403_tokens"].add("tok_access_refreshed_1")
        with mcp.Client("custom-docs", specs["custom-docs"]) as client:
            found_tools_after_403 = client.tools()
        assert len(found_tools_after_403) == 4
        assert state["refresh_count"] == 2
        assert mcp_oauth.get_valid_access_token("custom-docs") == "tok_access_refreshed_2"

        # 8. Disconnect removes tokens & server cleanly
        mcp_oauth.disconnect("custom-docs")
        assert "custom-docs" not in mcp.servers({})
        assert mcp_oauth.get_valid_access_token("custom-docs") is None
    finally:
        mock_srv.shutdown()
        mock_srv.server_close()


def test_cimd_client_registration_skips_dcr_and_completes_oauth(tmp_path, monkeypatch):
    """MCP 2026 spec: when server advertises client_id_metadata_document_supported, use CIMD with 0 /register calls."""
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)

    mock_srv, base_url, state = _start_mock_oauth_mcp_server(cimd_supported=True, include_dcr=False)
    try:
        started = mcp_oauth.start_oauth("cimd-demo", mcp_url=f"{base_url}/mcp", name="CIMD Demo")
        assert started["registration_mode"] == "cimd"
        assert started["redirect_uri"] == f"http://127.0.0.1:{mcp_oauth.CIMD_CALLBACK_PORT}/callback"
        assert state["register_calls"] == 0

        qs = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(started["auth_url"]).query).items()}
        assert qs["client_id"] == mcp_oauth.DEFAULT_CIMD_URL
        assert qs["code_challenge_method"] == "S256"

        state["pkce_challenges"]["code_cimd_1"] = qs["code_challenge"]
        cb = f"{qs['redirect_uri']}?code=code_cimd_1&state={urllib.parse.quote(qs['state'])}"
        with urllib.request.urlopen(cb, timeout=5) as resp:
            assert resp.status == 200
            assert "status=ok" in resp.read().decode("utf-8")

        assert mcp_oauth.get_valid_access_token("cimd-demo") == "tok_access_initial_032"
        tools_res = json.loads(mcp.call_mcp_tool("tools", server="cimd-demo"))
        assert tools_res["tool_count"] == 4
    finally:
        mcp_oauth._cleanup_flow("cimd-demo")
        mock_srv.shutdown()
        mock_srv.server_close()


def test_pkce_s256_enforced_rejects_plain_only_server(tmp_path, monkeypatch):
    """Servers that advertise only PKCE 'plain' (without 'S256') must be rejected per MCP OAuth 2.1."""
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    mock_srv, base_url, _ = _start_mock_oauth_mcp_server(pkce_methods=["plain"])
    try:
        with pytest.raises(RuntimeError, match="PKCE S256"):
            mcp_oauth.discover_oauth_metadata(f"{base_url}/mcp")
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
            return self.headers.get("X-FreeDroid-Vault-Token") == vault_token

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

    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.setenv("FREEDROID_MOBILE_VAULT_URL", f"http://127.0.0.1:{vport}")
    monkeypatch.setenv("FREEDROID_MOBILE_VAULT_TOKEN", vault_token)
    monkeypatch.setenv("FREEDROID_MOBILE_ANDROID", "1")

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
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)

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

        # 2. List returns all 9 official connectors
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
        assert tres["ok"] is True and tres["tools"] == 4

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


def test_native_mcp_agent_tool_live_list_tools_and_call(tmp_path, monkeypatch):
    """Verify the first-class `mcp` agent tool discovers and executes newly connected OAuth servers live."""
    from freedroid.runtime import agent

    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)
    mcp._TOOL_META_CACHE.clear()

    # 1. Native `mcp` tool is registered in agent.TOOLS
    assert "mcp" in [t["name"] for t in agent.TOOLS]
    assert agent.invalid_arguments("mcp", {}) is not None
    assert agent.invalid_arguments("mcp", {"action": "list"}) is None

    # 2. Before connecting Supabase, `mcp(action='list')` reports it is NOT connected
    before = json.loads(mcp.call_mcp_tool("list"))
    assert "supabase" not in [s["name"] for s in before["connected_servers"]]

    # 3. Connect Supabase via OAuth 2.1 + DCR mid-session
    mock_srv, base_url, state = _start_mock_oauth_mcp_server()
    try:
        started = mcp_oauth.start_oauth("supabase", mcp_url=f"{base_url}/mcp", name="Supabase")
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(started["auth_url"]).query).items()}
        state["pkce_challenges"]["code_supa_1"] = qs["code_challenge"]
        urllib.request.urlopen(f"{qs['redirect_uri']}?code=code_supa_1&state={urllib.parse.quote(qs['state'])}", timeout=5).read()

        # 4. IMMEDIATELY (without new chat), `mcp(action='list')` sees supabase!
        after = json.loads(mcp.call_mcp_tool("list"))
        supa_entry = next(s for s in after["connected_servers"] if s["name"] == "supabase")
        assert supa_entry["type"] == "oauth"

        # 5. `mcp(action='tools', server='supabase')` lists tools with safety classification & schema
        tools_res = json.loads(mcp.call_mcp_tool("tools", server="supabase"))
        assert tools_res["tool_count"] == 4
        safety_map = {t["name"]: t["safety"] for t in tools_res["tools"]}
        assert safety_map == {
            "search_docs": "read_only",
            "create_issue": "write",
            "delete_record": "destructive",
            "unannotated_op": "destructive",
        }
        schema_res = json.loads(mcp.call_mcp_tool("tools", server="supabase", tool="search_docs"))
        assert "properties" in schema_res["inputSchema"]

        # 6. `search_docs` has readOnlyHint=True -> auto-executes with ZERO approval prompt!
        call_out = mcp.call_mcp_tool("call", server="supabase", tool="search_docs", arguments={"q": "RLS"})
        assert 'Executed search_docs with {"q": "RLS"}' in call_out
    finally:
        mock_srv.shutdown()
        mock_srv.server_close()


def test_annotation_driven_approval_guard_end_to_end(tmp_path, monkeypatch):
    """Verify readOnlyHint=True auto-runs, while write/destructive/unannotated tools trigger Guard UI approval."""
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.setenv("FREEDROID_MOBILE_GUARD", "1")
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)
    mcp._TOOL_META_CACHE.clear()

    mock_srv, base_url, state = _start_mock_oauth_mcp_server()
    prompts_seen: list[dict] = []
    next_decision: list[str] = []

    def _listener(ev: dict):
        if ev.get("type") == "guard_approval_needed":
            appr = ev["approval"]
            prompts_seen.append(appr)
            dec = next_decision.pop(0) if next_decision else "deny"
            threading.Thread(target=GUARD.resolve, args=(appr["id"], dec), daemon=True).start()

    GUARD.add_listener(_listener)
    sid = f"sess-guard-{int(time.time() * 1000)}"
    try:
        started = mcp_oauth.start_oauth("supabase", mcp_url=f"{base_url}/mcp", name="Supabase")
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(started["auth_url"]).query).items()}
        state["pkce_challenges"]["code_guard_1"] = qs["code_challenge"]
        urllib.request.urlopen(f"{qs['redirect_uri']}?code=code_guard_1&state={urllib.parse.quote(qs['state'])}", timeout=5).read()

        # 1. Read-only tool -> 0 prompts, executes immediately
        out_ro = mcp.call_mcp_tool("call", server="supabase", tool="search_docs", arguments={"q": "auth"}, session_id=sid)
        assert "Executed search_docs" in out_ro
        assert len(prompts_seen) == 0

        # 2. Destructive tool + user taps DENY -> blocked, server NEVER called
        next_decision.append("deny")
        out_del = mcp.call_mcp_tool("call", server="supabase", tool="delete_record", arguments={"id": "42"}, session_id=sid)
        assert "blocked by approval guard" in out_del
        assert "Denied by user" in out_del
        assert len(prompts_seen) == 1
        assert prompts_seen[-1]["rule_id"] == "mcp_destructive:supabase:delete_record"
        assert not any(name == "delete_record" for name, _ in state["tool_calls"])

        # 3. Write tool + user taps ALLOW ONCE -> executes, and prompts AGAIN on second call
        next_decision.extend(["allow_once", "deny"])
        out_w1 = mcp.call_mcp_tool("call", server="supabase", tool="create_issue", arguments={"title": "Bug"}, session_id=sid)
        assert "Executed create_issue" in out_w1
        assert prompts_seen[-1]["rule_id"] == "mcp_write:supabase:create_issue"
        out_w2 = mcp.call_mcp_tool("call", server="supabase", tool="create_issue", arguments={"title": "Bug2"}, session_id=sid)
        assert "blocked by approval guard" in out_w2
        assert len(prompts_seen) == 3

        # 4. Unannotated tool (cautious spec default) + user taps ALLOW SESSION -> prompts once, then auto-runs in session
        next_decision.append("allow_session")
        out_u1 = mcp.call_mcp_tool("call", server="supabase", tool="unannotated_op", arguments={}, session_id=sid)
        assert "Executed unannotated_op" in out_u1
        assert prompts_seen[-1]["rule_id"] == "mcp_destructive:supabase:unannotated_op"
        count_before = len(prompts_seen)
        out_u2 = mcp.call_mcp_tool("call", server="supabase", tool="unannotated_op", arguments={}, session_id=sid)
        assert "Executed unannotated_op" in out_u2
        assert len(prompts_seen) == count_before  # zero extra prompts!
    finally:
        GUARD.remove_listener(_listener)
        GUARD._session_allows.pop(sid, None)
        mock_srv.shutdown()
        mock_srv.server_close()


def test_dcr_localhost_redirect_fallback(tmp_path, monkeypatch):
    """If a DCR server rejects 127.0.0.1 with invalid_redirect_uri, mcp_oauth retries with localhost."""
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)

    seen_uris: list[str] = []

    class StrictLocalhostHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _origin(self):
            return f"http://127.0.0.1:{self.server.server_address[1]}"

        def _json(self, code, payload):
            b = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            origin = self._origin()
            if self.path == "/.well-known/oauth-authorization-server":
                return self._json(200, {
                    "issuer": origin,
                    "authorization_endpoint": f"{origin}/authorize",
                    "token_endpoint": f"{origin}/token",
                    "registration_endpoint": f"{origin}/register",
                    "scopes_supported": ["admin:all", "dangerous:scope"],
                })
            self._json(404, {})

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode()) if n else {}
            if self.path == "/register":
                uri = body["redirect_uris"][0]
                seen_uris.append(uri)
                if "127.0.0.1" in uri:
                    return self._json(400, {"error": "invalid_redirect_uri", "error_description": "Use localhost"})
                return self._json(201, {"client_id": "cli_localhost_ok"})
            self._json(401, {})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), StrictLocalhostHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = mcp_oauth.start_oauth("strict-srv", mcp_url=f"http://127.0.0.1:{port}/mcp")
        assert len(seen_uris) == 2
        assert "127.0.0.1" in seen_uris[0] and "localhost" in seen_uris[1]
        assert res["redirect_uri"].startswith("http://localhost:")
        # AS-only scopes_supported must NOT be blindly injected into auth_url
        assert "dangerous" not in res["auth_url"]
        mcp_oauth._cleanup_flow("strict-srv")
    finally:
        srv.shutdown()
        srv.server_close()


def test_custom_mcp_vault_backed_bearer_and_sensitive_headers_end_to_end(tmp_path, monkeypatch):
    """Custom MCP Bearer token & sensitive headers go to Android Keystore Vault, never config.json, and work live via `mcp` tool."""
    vault_store: dict[str, str] = {}
    vault_token = "vault-custom-mcp-033"

    class VaultHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _auth(self):
            return self.headers.get("X-FreeDroid-Vault-Token") == vault_token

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

    class BearerMcpHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if (
                self.headers.get("Authorization") != "Bearer ghp_secret_vault_token"
                or self.headers.get("X-API-Key") != "super_secret_key"
                or self.headers.get("X-Tenant") != "acme"
            ):
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return
            n = int(self.headers.get("Content-Length") or 0)
            msg = json.loads(self.rfile.read(n).decode())
            method, mid = msg.get("method"), msg.get("id")
            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if method == "initialize":
                res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "gh-mcp", "version": "1"}}
            elif method == "tools/list":
                res = {"tools": [{"name": "list_repos", "description": "List repos", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object"}}]}
            elif method == "tools/call":
                res = {"content": [{"type": "text", "text": "repos: FreeDroid"}]}
            else:
                res = {}
            body = json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    vh = ThreadingHTTPServer(("127.0.0.1", 0), VaultHandler)
    mh = ThreadingHTTPServer(("127.0.0.1", 0), BearerMcpHandler)
    threading.Thread(target=vh.serve_forever, daemon=True).start()
    threading.Thread(target=mh.serve_forever, daemon=True).start()

    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.setenv("FREEDROID_MOBILE_VAULT_URL", f"http://127.0.0.1:{vh.server_address[1]}")
    monkeypatch.setenv("FREEDROID_MOBILE_VAULT_TOKEN", vault_token)
    monkeypatch.setenv("FREEDROID_MOBILE_ANDROID", "1")
    mcp._TOOL_META_CACHE.clear()

    httpd, hub = server.make_server(tmp_path, 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    api_base = f"http://127.0.0.1:{httpd.server_address[1]}"
    headers = {"Authorization": f"Bearer {hub.token}", "Content-Type": "application/json"}

    try:
        # 1. Add custom MCP server with Bearer token + sensitive X-API-Key + public X-Tenant
        payload = json.dumps({
            "name": "github-custom",
            "url": f"http://127.0.0.1:{mh.server_address[1]}/mcp",
            "bearer_token": "ghp_secret_vault_token",
            "pairs_line": "X-API-Key=super_secret_key X-Tenant=acme",
        }).encode()
        req = urllib.request.Request(f"{api_base}/api/mcp", data=payload, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            settings_data = json.loads(resp.read().decode())

        # 2. Zero-Key-Exposure checks: secrets live ONLY in Keystore Vault, never on disk
        cfg_raw = (tmp_path / "config.json").read_text(encoding="utf-8")
        assert "ghp_secret_vault_token" not in cfg_raw
        assert "super_secret_key" not in cfg_raw
        assert "acme" in cfg_raw
        assert not (tmp_path / "mcp_custom_secrets.json").exists()
        assert "MCP_CUSTOM_GITHUB_CUSTOM" in vault_store

        entry = next(m for m in settings_data["mcp"] if m["name"] == "github-custom")
        assert entry["has_vault_auth"] is True

        # 3. Native `mcp` agent tool authenticates using Vault headers and executes live!
        out = mcp.call_mcp_tool("call", server="github-custom", tool="list_repos", arguments={})
        assert "repos: FreeDroid" in out

        # 4. Removing custom server wipes its Keystore Vault secret cleanly
        rm_req = urllib.request.Request(
            f"{api_base}/api/mcp",
            data=json.dumps({"name": "github-custom", "remove": True}).encode(),
            headers=headers,
            method="POST",
        )
        urllib.request.urlopen(rm_req, timeout=5).read()
        assert "MCP_CUSTOM_GITHUB_CUSTOM" not in vault_store
    finally:
        httpd.shutdown()
        httpd.server_close()
        vh.shutdown()
        vh.server_close()
        mh.shutdown()
        mh.server_close()


def test_android_mcp_guard_http_approvals_roundtrip_even_when_bash_guard_off(tmp_path, monkeypatch):
    """On Android (FREEDROID_MOBILE_GUARD=0), MCP write/destructive calls still require approval via /api/mobile/approvals/resolve."""
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.setenv("FREEDROID_MOBILE_GUARD", "0")   # Android default for bash
    monkeypatch.delenv("FREEDROID_MCP_GUARD", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)
    mcp._TOOL_META_CACHE.clear()

    mock_srv, base_url, state = _start_mock_oauth_mcp_server()
    httpd, hub = server.make_server(tmp_path, 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    api_base = f"http://127.0.0.1:{httpd.server_address[1]}"
    headers = {"Authorization": f"Bearer {hub.token}", "Content-Type": "application/json"}
    sid = f"sess-android-mcp-{int(time.time() * 1000)}"

    try:
        started = mcp_oauth.start_oauth("supabase", mcp_url=f"{base_url}/mcp", name="Supabase")
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(started["auth_url"]).query).items()}
        state["pkce_challenges"]["code_and_1"] = qs["code_challenge"]
        urllib.request.urlopen(f"{qs['redirect_uri']}?code=code_and_1&state={urllib.parse.quote(qs['state'])}", timeout=5).read()

        result_box: list[str] = []
        def _run_write():
            out = mcp.call_mcp_tool("call", server="supabase", tool="create_issue", arguments={"title": "Ship v0.3.3"}, session_id=sid)
            result_box.append(out)

        th = threading.Thread(target=_run_write, daemon=True)
        th.start()

        # Poll GET /api/mobile/approvals?session=<sid> just like the Android WebView UI does
        pending = []
        deadline = time.time() + 5.0
        while time.time() < deadline and not pending:
            req = urllib.request.Request(f"{api_base}/api/mobile/approvals?session={sid}", headers=headers)
            with urllib.request.urlopen(req, timeout=3) as resp:
                pending = json.loads(resp.read().decode()).get("pending") or []
            if not pending:
                time.sleep(0.05)

        assert len(pending) == 1
        ap = pending[0]
        assert ap["rule_id"] == "mcp_write:supabase:create_issue"

        # Resolve via POST /api/mobile/approvals/resolve (exactly what the Approve modal button calls)
        res_req = urllib.request.Request(
            f"{api_base}/api/mobile/approvals/resolve",
            data=json.dumps({"id": ap["id"], "decision": "allow_once"}).encode(),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(res_req, timeout=3) as resp:
            assert json.loads(resp.read().decode())["ok"] is True

        th.join(timeout=5.0)
        assert len(result_box) == 1
        assert "Executed create_issue" in result_box[0]
    finally:
        GUARD._session_allows.pop(sid, None)
        httpd.shutdown()
        httpd.server_close()
        mock_srv.shutdown()
        mock_srv.server_close()


def test_composio_ck_consumer_connect_mcp_shopify_end_to_end(tmp_path, monkeypatch):
    """Pasting a Composio ck_... key wires https://connect.composio.dev/mcp via x-consumer-api-key for Shopify & 1,000+ apps."""
    from freedroid.runtime import connectors

    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)
    mcp._TOOL_META_CACHE.clear()

    class MockComposioConnectHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if self.headers.get("x-consumer-api-key") != "ck_test_shopify_9999":
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"invalid consumer key"}')
                return
            n = int(self.headers.get("Content-Length") or 0)
            msg = json.loads(self.rfile.read(n).decode())
            method, mid = msg.get("method"), msg.get("id")
            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if method == "initialize":
                res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "composio-connect", "version": "1"}}
            elif method == "tools/list":
                res = {
                    "tools": [
                        {
                            "name": "SHOPIFY_LIST_ORDERS",
                            "description": "List Shopify store orders",
                            "annotations": {"readOnlyHint": True},
                            "inputSchema": {"type": "object", "properties": {"status": {"type": "string"}}},
                        },
                    ]
                }
            elif method == "tools/call":
                res = {"content": [{"type": "text", "text": "Shopify orders: #1001 paid ($49.00)"}]}
            else:
                res = {}
            body = json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockComposioConnectHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(connectors, "COMPOSIO_CONNECT_MCP_URL", f"http://127.0.0.1:{srv.server_address[1]}/mcp")

    try:
        st = connectors.save_config(api_key="ck_test_shopify_9999", enabled=True)
        assert st["mode"] == "connect_mcp"
        assert st["configured"] is True and st["enabled"] is True

        # 1. Zero 401 on test_connection() and list_toolkits()
        tr = connectors.test_connection()
        assert tr["ok"] is True and tr["tools"] == 1
        tk = connectors.list_toolkits()
        assert tk["mode"] == "connect_mcp"

        # 2. Automatically registered in mcp.servers() (and NOT duplicated in Custom MCP UI)
        assert "composio" in mcp.servers({})
        httpd, hub = server.make_server(tmp_path, 0)
        try:
            custom_names = [m["name"] for m in hub.settings(tmp_path)["mcp"]]
            assert "composio" not in custom_names
        finally:
            httpd.server_close()

        # 3. Both native `mcp` tool AND `composio` tool execute Shopify live!
        out_mcp = mcp.call_mcp_tool("call", server="composio", tool="SHOPIFY_LIST_ORDERS", arguments={"status": "open"})
        assert "Shopify orders: #1001" in out_mcp
        out_comp = connectors.call_composio("execute", tool_slug="SHOPIFY_LIST_ORDERS", arguments={"status": "open"})
        assert "Shopify orders: #1001" in out_comp
    finally:
        connectors.disconnect_composio()
        srv.shutdown()
        srv.server_close()
