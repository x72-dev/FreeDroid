"""360-degree tests for FreeDroid Composio Connectors Hub, Zero-Key-Exposure Vault, and PRoot networking."""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from freedroid import server
from freedroid.runtime import agent, connectors, mobile_sandbox, mobile_vault


def test_composio_agent_tool_registered():
    names = [t["name"] for t in agent.TOOLS]
    assert "composio" in names
    assert "connector" not in names
    assert agent.invalid_arguments("composio", {}) is not None
    assert agent.invalid_arguments("composio", {"action": "list_connected"}) is None


def test_composio_key_never_leaks_to_state_or_ui(tmp_path, monkeypatch):
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)

    st = connectors.save_config(api_key="ak_live_supersecret_987654", user_id="user-x72", enabled=True)
    assert st["configured"] is True
    assert st["enabled"] is True
    assert st["user_id"] == "user-x72"
    assert "ak_live_supersecret_987654" not in json.dumps(st)
    assert "••••" in st["masked_key"]

    # connectors.json must NEVER contain the plaintext API key
    state_raw = (tmp_path / "connectors.json").read_text(encoding="utf-8")
    assert "ak_live_supersecret_987654" not in state_raw

    # context_block() advertises Composio cleanly without leaking keys
    ctx = connectors.context_block()
    assert "<connectors>" in ctx
    assert "composio" in ctx.lower()
    assert "ak_live_supersecret_987654" not in ctx

    # Disconnect removes key completely
    disc = connectors.disconnect_composio()
    assert disc["configured"] is False
    assert disc["enabled"] is False
    assert connectors.context_block() == ""


def test_composio_android_keystore_vault_broker(tmp_path, monkeypatch):
    """Verify COMPOSIO_API_KEY routes exclusively to the Android Keystore Vault HTTP broker."""
    vault_store: dict[str, str] = {}
    vault_token = "vault-test-token-v031"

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
            val = data.get("value")
            if val:
                vault_store[data["name"]] = val
            else:
                vault_store.pop(data["name"], None)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def do_DELETE(self):
            if not self._auth():
                self.send_response(403)
                self.end_headers()
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            name = (qs.get("name") or [""])[0]
            vault_store.pop(name, None)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

    vh = ThreadingHTTPServer(("127.0.0.1", 0), VaultHandler)
    vport = vh.server_address[1]
    vt = threading.Thread(target=vh.serve_forever, daemon=True)
    vt.start()

    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.setenv("FREEDROID_MOBILE_VAULT_URL", f"http://127.0.0.1:{vport}")
    monkeypatch.setenv("FREEDROID_MOBILE_VAULT_TOKEN", vault_token)
    monkeypatch.setenv("FREEDROID_MOBILE_ANDROID", "1")

    try:
        st = connectors.save_config(api_key="ak_vault_secret_only_031", enabled=True)
        assert st["configured"] is True
        assert st["vault_backed"] is True
        assert vault_store.get("COMPOSIO_API_KEY") == "ak_vault_secret_only_031"
        assert "ak_vault_secret_only_031" in mobile_vault.known_secret_values()
        # No fallback secrets file on disk when Vault is active
        assert not (tmp_path / "connector_secrets.json").exists()
        assert "ak_vault_secret_only_031" not in (tmp_path / "connectors.json").read_text(encoding="utf-8")

        connectors.disconnect_composio()
        assert "COMPOSIO_API_KEY" not in vault_store
    finally:
        vh.shutdown()
        vh.server_close()


def test_composio_full_v3_oauth_and_tool_execution_flow(tmp_path, monkeypatch):
    """Test real HTTP flow against a loopback Composio v3/v3.1 server."""
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)

    created_auth_configs: list[dict] = []
    link_requests: list[dict] = []
    executed_calls: list[dict] = []
    deleted_accounts: list[str] = []

    class MockComposioHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, code: int, payload: dict):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get("x-api-key") != "ak_mock_valid":
                return self._json(401, {"error": {"message": "Unauthorized"}})
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/v3/toolkits":
                return self._json(200, {
                    "items": [
                        {
                            "slug": "github",
                            "name": "GitHub",
                            "meta": {
                                "logo": "https://logos.composio.dev/api/github",
                                "description": "Repositories, PRs, Issues, and Actions",
                                "categories": [{"name": "Developer Tools"}],
                            },
                            "auth_schemes": ["OAUTH2"],
                            "composio_managed_auth_schemes": ["OAUTH2"],
                        },
                        {
                            "slug": "gmail",
                            "name": "Gmail",
                            "meta": {
                                "logo": "https://logos.composio.dev/api/gmail",
                                "description": "Read and send emails",
                                "categories": [{"name": "Productivity"}],
                            },
                            "auth_schemes": ["OAUTH2"],
                            "composio_managed_auth_schemes": ["OAUTH2"],
                        },
                    ]
                })
            if parsed.path == "/api/v3/connected_accounts":
                items = []
                if "ca_gh_123" not in deleted_accounts:
                    items.append({
                        "id": "ca_gh_123",
                        "toolkit": {"slug": "github"},
                        "auth_config": {"id": "ac_gh_1", "auth_scheme": "OAUTH2", "is_composio_managed": True},
                        "user_id": "freedroid-test",
                        "status": "ACTIVE",
                    })
                return self._json(200, {"items": items})
            if parsed.path == "/api/v3/auth_configs":
                qs = urllib.parse.parse_qs(parsed.query)
                if qs.get("toolkit_slug") == ["gmail"]:
                    return self._json(200, {"items": []})
                return self._json(200, {"items": [{"id": "ac_gh_1", "is_composio_managed": True, "status": "ENABLED"}]})
            if parsed.path == "/api/v3/tools":
                return self._json(200, {
                    "items": [{
                        "slug": "GITHUB_LIST_REPOSITORIES",
                        "name": "List repositories",
                        "toolkit": {"slug": "github"},
                        "description": "List GitHub repositories for the authenticated user",
                        "input_parameters": {"required": ["owner"]},
                    }]
                })
            if parsed.path == "/api/v3/tools/GITHUB_LIST_REPOSITORIES":
                return self._json(200, {
                    "slug": "GITHUB_LIST_REPOSITORIES",
                    "name": "List repositories",
                    "description": "List repos",
                    "input_parameters": {"type": "object", "properties": {"owner": {"type": "string"}}},
                })
            self._json(404, {"message": "not found"})

        def do_POST(self):
            if self.headers.get("x-api-key") != "ak_mock_valid":
                return self._json(401, {"error": {"message": "Unauthorized"}})
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            if self.path == "/api/v3.1/auth_configs":
                created_auth_configs.append(body)
                return self._json(201, {"auth_config": {"id": "ac_gmail_new"}})
            if self.path == "/api/v3/connected_accounts/link":
                link_requests.append(body)
                return self._json(201, {
                    "link_token": "lt_abc",
                    "redirect_url": "https://connect.composio.dev/link/lt_abc",
                    "connected_account_id": "ca_gmail_999",
                    "expires_at": "2027-01-01T18:00:00Z",
                })
            if self.path == "/api/v3.1/tools/execute/GITHUB_LIST_REPOSITORIES":
                executed_calls.append(body)
                return self._json(200, {
                    "successful": True,
                    "data": {"repos": ["x72-dev/FreeDroid"]},
                })
            self._json(404, {"message": "not found"})

        def do_DELETE(self):
            if self.headers.get("x-api-key") != "ak_mock_valid":
                return self._json(401, {"error": {"message": "Unauthorized"}})
            acc_id = self.path.rsplit("/", 1)[-1]
            deleted_accounts.append(acc_id)
            self._json(200, {"deleted": True})

    ms = ThreadingHTTPServer(("127.0.0.1", 0), MockComposioHandler)
    mport = ms.server_address[1]
    mt = threading.Thread(target=ms.serve_forever, daemon=True)
    mt.start()
    monkeypatch.setattr(connectors, "COMPOSIO_BASE_URL", f"http://127.0.0.1:{mport}")

    try:
        connectors.save_config(api_key="ak_mock_valid", user_id="freedroid-test", enabled=True)

        # 1. Test connection
        test_res = connectors.test_connection()
        assert test_res["ok"] is True
        assert test_res["active_count"] == 1

        # 2. Toolkits list includes official logos + merged connected status
        tk_res = connectors.list_toolkits()
        assert len(tk_res["toolkits"]) == 2
        gh = next(t for t in tk_res["toolkits"] if t["slug"] == "github")
        gm = next(t for t in tk_res["toolkits"] if t["slug"] == "gmail")
        assert gh["logo"] == "https://logos.composio.dev/api/github"
        assert gh["connected"] is True and gh["connected_account_id"] == "ca_gh_123"
        assert gm["logo"] == "https://logos.composio.dev/api/gmail"
        assert gm["connected"] is False

        # 3. Connect Link auto-creates Composio-managed auth config + passes freedroid:// callback
        link = connectors.create_connect_link("gmail")
        assert link["redirect_url"] == "https://connect.composio.dev/link/lt_abc"
        assert len(created_auth_configs) == 1
        assert created_auth_configs[0]["auth_config"]["type"] == "use_composio_managed_auth"
        assert link_requests[0]["callback_url"].startswith("freedroid://auth-callback?source=composio")

        # 4. Agent `composio` tool: search_tools, get_tool, execute
        tools_out = json.loads(connectors.call_composio("search_tools", toolkit_slug="github"))
        assert tools_out["tools"][0]["slug"] == "GITHUB_LIST_REPOSITORIES"
        schema_out = json.loads(connectors.call_composio("get_tool", tool_slug="GITHUB_LIST_REPOSITORIES"))
        assert schema_out["slug"] == "GITHUB_LIST_REPOSITORIES"
        exec_out = json.loads(connectors.call_composio(
            "execute", tool_slug="GITHUB_LIST_REPOSITORIES", arguments={"owner": "x72-dev"}
        ))
        assert exec_out["successful"] is True
        assert exec_out["data"]["repos"] == ["x72-dev/FreeDroid"]
        assert executed_calls[0]["user_id"] == "freedroid-test"

        # 5. Context block now includes github
        assert "github" in connectors.context_block()

        # 6. Disconnect individual connected account
        connectors.disconnect_account("ca_gh_123")
        assert "ca_gh_123" in deleted_accounts
        assert connectors.list_connected_accounts() == []
    finally:
        ms.shutdown()
        ms.server_close()


def test_live_http_composio_api_auth_crud_and_concurrency(tmp_path, monkeypatch):
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    monkeypatch.delenv("FREEDROID_MOBILE_VAULT_URL", raising=False)
    monkeypatch.delenv("FREEDROID_MOBILE_ANDROID", raising=False)

    httpd, hub = server.make_server(tmp_path, 0)
    token = hub.token
    port = httpd.server_address[1]
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    try:
        # 1. Unauthenticated request rejected
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/api/composio/status", timeout=3)
        assert exc_info.value.code in (401, 403)

        # 2. Save Composio API key over HTTP — must NEVER echo back
        save_body = json.dumps({"api_key": "ak_http_secret_xyz999", "enabled": True}).encode("utf-8")
        req = urllib.request.Request(f"{base}/api/composio/config", data=save_body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=3) as resp:
            raw = resp.read().decode("utf-8")
        assert "ak_http_secret_xyz999" not in raw
        st = json.loads(raw)
        assert st["configured"] is True and st["enabled"] is True

        # 3. 40 concurrent status reads with 0 errors
        errors: list[str] = []

        def _worker():
            try:
                r = urllib.request.Request(f"{base}/api/composio/status", headers=headers)
                with urllib.request.urlopen(r, timeout=5) as resp:
                    d = json.loads(resp.read().decode("utf-8"))
                    assert d["configured"] is True
            except Exception as e:
                errors.append(str(e))

        threads = [threading.Thread(target=_worker) for _ in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        assert errors == []

        # 4. Disconnect cleans up
        req = urllib.request.Request(f"{base}/api/composio/disconnect", data=b"{}", headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=3) as resp:
            disc = json.loads(resp.read().decode("utf-8"))
        assert disc["configured"] is False
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_proot_network_setup_configures_ipv6_dns_hosts_and_ca_bundle(tmp_path, monkeypatch):
    fake_proot = tmp_path / "libproot.so"
    fake_proot.write_bytes(b"proot")
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin" / "sh").write_bytes(b"sh")

    monkeypatch.setenv("FREEDROID_PROOT_BIN", str(fake_proot))
    monkeypatch.setenv("FREEDROID_PROOT_ROOTFS", str(rootfs))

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
