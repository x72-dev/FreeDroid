"""Native MCP OAuth 2.1 + PKCE + Dynamic Client Registration (RFC 9728 / 8414 / 7591 / 8252).

Lets FreeDroid users connect to official remote MCP servers (Notion, Linear, GitHub,
Vercel, Supabase, Atlassian/Jira, Cloudflare, Figma, Sentry, Intercom, or any custom
remote MCP URL) with 1-click official OAuth sign-in — ZERO API keys and ZERO backend.

Security invariants:
- OAuth access_token, refresh_token, and any client_secret are stored exclusively in
  Android Keystore Vault (`MCP_OAUTH_<ID>`) or a `0600` desktop fallback file, NEVER in
  `mcp_oauth.json` and NEVER returned to the web UI.
- PKCE `S256` and constant-time `state` verification are enforced on every flow.
- Callback server binds strictly to `127.0.0.1` on an ephemeral port and auto-closes
  after completing the exchange or timing out (5 minutes).
- Redirects straight back to FreeDroid via `freedroid://auth-callback`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from freedroid.runtime import mobile_vault
from freedroid.runtime.auth import home

_STATE_LOCK = threading.RLock()
_FLOWS_LOCK = threading.Lock()
_ACTIVE_FLOWS: dict[str, dict[str, Any]] = {}

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_OAUTH_TIMEOUT_S = 300
_HTTP_TIMEOUT_S = 20
DEFAULT_CIMD_URL = "https://x72-dev.github.io/FreeDroid/oauth-client.json"
CIMD_CALLBACK_PORT = 48721

# Official DCR-enabled remote MCP connectors (verified 2026 endpoints)
OFFICIAL_MCP_CONNECTORS: list[dict[str, Any]] = [
    {
        "id": "notion",
        "name": "Notion",
        "category": "Workspace & Design",
        "url": "https://mcp.notion.com/mcp",
        "domain": "notion.so",
        "description": "Search pages & databases, read content, and create or update Notion docs.",
    },
    {
        "id": "linear",
        "name": "Linear",
        "category": "Code & Cloud",
        "url": "https://mcp.linear.app/mcp",
        "domain": "linear.app",
        "description": "Inspect teams, search & triage issues, create tickets, and update projects.",
    },
    {
        "id": "vercel",
        "name": "Vercel",
        "category": "Code & Cloud",
        "url": "https://mcp.vercel.com",
        "domain": "vercel.com",
        "description": "Inspect projects, deployments, build logs, and web analytics.",
    },
    {
        "id": "supabase",
        "name": "Supabase",
        "category": "Code & Cloud",
        "url": "https://mcp.supabase.com/mcp",
        "domain": "supabase.com",
        "description": "Query Postgres tables, inspect schemas, manage Edge Functions, and view logs.",
    },
    {
        "id": "atlassian",
        "name": "Atlassian (Jira & Confluence)",
        "category": "Workspace & Design",
        "url": "https://mcp.atlassian.com/v2/mcp",
        "domain": "atlassian.com",
        "description": "Search & manage Jira issues, Confluence pages, and Bitbucket projects.",
    },
    {
        "id": "cloudflare",
        "name": "Cloudflare",
        "category": "Code & Cloud",
        "url": "https://mcp.cloudflare.com/mcp",
        "domain": "cloudflare.com",
        "description": "Manage Workers, D1 databases, R2 storage, KV, and DNS zones.",
    },
    {
        "id": "figma",
        "name": "Figma",
        "category": "Workspace & Design",
        "url": "https://mcp.figma.com/mcp",
        "domain": "figma.com",
        "description": "Read Figma designs, inspect frames, variables, and generate code from layouts.",
    },
    {
        "id": "sentry",
        "name": "Sentry",
        "category": "Code & Cloud",
        "url": "https://mcp.sentry.dev/mcp",
        "domain": "sentry.io",
        "description": "Inspect crash reports, stack traces, issues, and release health.",
    },
    {
        "id": "intercom",
        "name": "Intercom",
        "category": "Workspace & Design",
        "url": "https://mcp.intercom.com/mcp",
        "domain": "intercom.com",
        "description": "Search customer conversations, contacts, and help articles.",
    },
]

OFFICIAL_BY_ID: dict[str, dict[str, Any]] = {c["id"]: c for c in OFFICIAL_MCP_CONNECTORS}


def _ssl_context() -> ssl.SSLContext:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _meta_path() -> Path:
    return home() / "mcp_oauth.json"


def _fallback_tokens_path() -> Path:
    return home() / "mcp_oauth_tokens.json"


def _vault_key(connector_id: str) -> str:
    return f"MCP_OAUTH_{connector_id.upper()}"


def _read_meta() -> dict[str, Any]:
    p = _meta_path()
    try:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"connectors": {}}


def _write_meta(data: dict[str, Any]) -> None:
    p = _meta_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def _read_fallback_tokens() -> dict[str, dict[str, Any]]:
    p = _fallback_tokens_path()
    try:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def _write_fallback_tokens(data: dict[str, dict[str, Any]]) -> None:
    p = _fallback_tokens_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


def _load_secret_bundle(connector_id: str) -> dict[str, Any]:
    vk = _vault_key(connector_id)
    if mobile_vault.is_mobile_vault_active():
        raw = mobile_vault.get_api_keys().get(vk) or ""
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}
    bundle = _read_fallback_tokens().get(vk)
    return dict(bundle) if isinstance(bundle, dict) else {}


def _save_secret_bundle(connector_id: str, bundle: dict[str, Any] | None) -> None:
    vk = _vault_key(connector_id)
    if mobile_vault.is_mobile_vault_active():
        mobile_vault.set_api_key(vk, json.dumps(bundle) if bundle else None)
        return
    with _STATE_LOCK:
        all_toks = _read_fallback_tokens()
        if bundle:
            all_toks[vk] = bundle
        else:
            all_toks.pop(vk, None)
        _write_fallback_tokens(all_toks)


def _validate_id(cid: str) -> str:
    clean = (cid or "").strip().lower()
    if not _ID_RE.match(clean):
        raise ValueError(f"Invalid connector ID: {cid!r}. Use lowercase letters, digits, hyphens, or underscores.")
    return clean


def _validate_https_url(url: str) -> str:
    clean = (url or "").strip()
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme not in ("https", "http"):
        raise ValueError("MCP server URL must start with https:// (or http:// for localhost).")
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Remote MCP servers must use https:// for OAuth 2.1 security.")
    if not parsed.netloc:
        raise ValueError("Invalid MCP server URL.")
    return clean


def _http_json(
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = _HTTP_TIMEOUT_S,
) -> tuple[int, dict[str, str], Any]:
    hdrs = {
        "Accept": "application/json",
        "User-Agent": "FreeDroid-MCP-OAuth/0.3.2",
        **(headers or {}),
    }
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except Exception:
                parsed = {"raw": raw}
            return resp.status, resp_hdrs, parsed
    except urllib.error.HTTPError as exc:
        raw = ""
        try:
            raw = exc.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        resp_hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except Exception:
            parsed = {"raw": raw[:400]}
        return exc.code, resp_hdrs, parsed


def _parse_www_authenticate(header_val: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if not header_val:
        return out
    for m in re.finditer(r'([a-zA-Z0-9_-]+)="([^"]*)"', header_val):
        out[m.group(1).lower()] = m.group(2)
    return out


def discover_oauth_metadata(mcp_url: str) -> dict[str, Any]:
    """RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata."""
    url = _validate_https_url(mcp_url)
    parsed = urllib.parse.urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    prm_urls: list[str] = []
    # 1. Probe MCP endpoint to see if it returns 401 + WWW-Authenticate resource_metadata
    probe_body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "FreeDroid", "version": "0.3.2"},
        },
    }).encode("utf-8")
    try:
        code, hdrs, _ = _http_json(
            "POST",
            url,
            body=probe_body,
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            timeout=12,
        )
        if code in (401, 403):
            wa = _parse_www_authenticate(hdrs.get("www-authenticate", ""))
            if wa.get("resource_metadata"):
                prm_urls.append(wa["resource_metadata"])
    except Exception:
        pass

    # 2. Well-known Protected Resource Metadata candidates (RFC 9728)
    path_suffix = parsed.path.rstrip("/")
    if path_suffix:
        prm_urls.append(f"{origin}/.well-known/oauth-protected-resource{path_suffix}")
    prm_urls.append(f"{origin}/.well-known/oauth-protected-resource")

    auth_server_origin = origin
    resource_id = url
    scopes: list[str] = []

    seen_prm = set()
    for prm_url in prm_urls:
        if prm_url in seen_prm:
            continue
        seen_prm.add(prm_url)
        try:
            code, _, data = _http_json("GET", prm_url, timeout=10)
            if code == 200 and isinstance(data, dict):
                servers = data.get("authorization_servers")
                if isinstance(servers, list) and servers and isinstance(servers[0], str):
                    auth_server_origin = servers[0].rstrip("/")
                if isinstance(data.get("resource"), str) and data["resource"].strip():
                    resource_id = data["resource"].strip()
                if isinstance(data.get("scopes_supported"), list):
                    scopes = [str(s) for s in data["scopes_supported"] if isinstance(s, str)]
                break
        except Exception:
            continue

    # 3. Authorization Server Metadata (RFC 8414 + OIDC fallback)
    as_parsed = urllib.parse.urlparse(auth_server_origin)
    as_base = f"{as_parsed.scheme}://{as_parsed.netloc}"
    as_path = as_parsed.path.rstrip("/")
    as_candidates = []
    if as_path:
        as_candidates.append(f"{as_base}/.well-known/oauth-authorization-server{as_path}")
        as_candidates.append(f"{as_base}/.well-known/openid-configuration{as_path}")
        as_candidates.append(f"{auth_server_origin}/.well-known/openid-configuration")
    as_candidates.append(f"{as_base}/.well-known/oauth-authorization-server")
    as_candidates.append(f"{as_base}/.well-known/openid-configuration")

    meta: dict[str, Any] = {}
    for cand in as_candidates:
        try:
            code, _, data = _http_json("GET", cand, timeout=10)
            if code == 200 and isinstance(data, dict) and data.get("authorization_endpoint") and data.get("token_endpoint"):
                meta = data
                break
        except Exception:
            continue

    if not meta:
        raise RuntimeError(
            f"Could not discover OAuth 2.1 metadata for {url}. "
            "This server may not support OAuth 2.1 discovery yet."
        )

    cc_methods = meta.get("code_challenge_methods_supported")
    if isinstance(cc_methods, list) and cc_methods and "S256" not in cc_methods:
        raise RuntimeError("This OAuth server does not support PKCE S256 (required by MCP OAuth 2.1).")

    return {
        "issuer": str(meta.get("issuer") or ""),
        "resource": resource_id,
        "authorization_endpoint": str(meta["authorization_endpoint"]),
        "token_endpoint": str(meta["token_endpoint"]),
        "registration_endpoint": str(meta.get("registration_endpoint") or ""),
        "client_id_metadata_document_supported": bool(meta.get("client_id_metadata_document_supported", False)),
        "scopes_supported": scopes,
    }


def register_dynamic_client(registration_endpoint: str, redirect_uri: str) -> dict[str, str]:
    """RFC 7591 Dynamic Client Registration for a public mobile/desktop client (PKCE, no secret)."""
    if not registration_endpoint:
        raise RuntimeError(
            "This MCP server does not advertise a Dynamic Client Registration endpoint (/register)."
        )
    payload = json.dumps({
        "client_name": "FreeDroid",
        "client_uri": "https://github.com/x72-dev/FreeDroid",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }).encode("utf-8")

    code, _, data = _http_json(
        "POST",
        registration_endpoint,
        body=payload,
        headers={"Content-Type": "application/json"},
        timeout=15,
    )
    if code not in (200, 201) or not isinstance(data, dict) or not data.get("client_id"):
        detail = " - ".join(str(x) for x in (data.get("error"), data.get("error_description"), data.get("message")) if x) or str(data)[:220]
        raise RuntimeError(f"Dynamic Client Registration failed (HTTP {code}): {detail}")

    return {
        "client_id": str(data["client_id"]),
        "client_secret": str(data.get("client_secret") or ""),
    }


def _exchange_code(
    token_endpoint: str,
    *,
    code: str,
    redirect_uri: str,
    client_id: str,
    code_verifier: str,
    client_secret: str = "",
    resource: str = "",
) -> dict[str, Any]:
    form: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "code_verifier": code_verifier,
    }
    if client_secret:
        form["client_secret"] = client_secret
    if resource:
        form["resource"] = resource

    body = urllib.parse.urlencode(form).encode("utf-8")
    status, _, data = _http_json(
        "POST",
        token_endpoint,
        body=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=20,
    )
    if status != 200 or not isinstance(data, dict) or not data.get("access_token"):
        detail = data.get("error_description") or data.get("error") or str(data)[:240]
        raise RuntimeError(f"OAuth token exchange failed (HTTP {status}): {detail}")
    return data


def _refresh_access_token(connector_id: str, meta_entry: dict[str, Any], bundle: dict[str, Any]) -> str | None:
    refresh_tok = str(bundle.get("refresh_token") or "").strip()
    token_endpoint = str(meta_entry.get("token_endpoint") or "").strip()
    client_id = str(meta_entry.get("client_id") or "").strip()
    if not (refresh_tok and token_endpoint and client_id):
        return None

    form: dict[str, str] = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_tok,
        "client_id": client_id,
    }
    if bundle.get("client_secret"):
        form["client_secret"] = str(bundle["client_secret"])
    if meta_entry.get("resource"):
        form["resource"] = str(meta_entry["resource"])

    body = urllib.parse.urlencode(form).encode("utf-8")
    status, _, data = _http_json(
        "POST",
        token_endpoint,
        body=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=20,
    )
    if status != 200 or not isinstance(data, dict) or not data.get("access_token"):
        return None

    new_access = str(data["access_token"])
    new_refresh = str(data.get("refresh_token") or refresh_tok)
    expires_in = int(data.get("expires_in") or 3600)
    updated_bundle = {
        **bundle,
        "access_token": new_access,
        "refresh_token": new_refresh,
        "expires_at": int(time.time()) + max(60, expires_in),
    }
    _save_secret_bundle(connector_id, updated_bundle)
    return new_access


def get_valid_access_token(connector_id: str, *, force_refresh: bool = False) -> str | None:
    """Return a valid Bearer access token for `connector_id`, auto-refreshing if needed."""
    cid = _validate_id(connector_id)
    bundle = _load_secret_bundle(cid)
    access = str(bundle.get("access_token") or "").strip()
    if not access:
        return None
    expires_at = int(bundle.get("expires_at") or 0)
    now = int(time.time())
    if not force_refresh and (expires_at == 0 or now < expires_at - 60):
        return access

    with _STATE_LOCK:
        meta = _read_meta()
        entry = (meta.get("connectors") or {}).get(cid)
    if isinstance(entry, dict):
        refreshed = _refresh_access_token(cid, entry, bundle)
        if refreshed:
            return refreshed
    return access if not force_refresh else None


def _callback_html(title: str, detail: str, deep_link: str, ok: bool) -> bytes:
    safe_title = html.escape(title)
    safe_detail = html.escape(detail)
    safe_link = html.escape(deep_link, quote=True)
    color = "#059669" if ok else "#dc2626"
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{safe_title}</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;background:#f8fafc;color:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px;box-sizing:border-box;}}
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:24px;max-width:420px;width:100%;text-align:center;box-shadow:0 4px 20px rgba(0,0,0,0.06);}}
h1{{font-size:19px;margin:0 0 8px;color:{color};}}
p{{font-size:14px;color:#475569;margin:0 0 18px;line-height:1.45;}}
a.btn{{display:inline-block;background:#0f172a;color:#fff;text-decoration:none;padding:11px 20px;border-radius:10px;font-weight:600;font-size:14px;}}
</style></head><body><div class="card">
<h1>{safe_title}</h1><p>{safe_detail}</p>
<a class="btn" href="{safe_link}">Return to FreeDroid</a>
</div>
<script>setTimeout(function(){{try{{window.location.replace({json.dumps(deep_link)});}}catch(e){{}}}}, 120);</script>
</body></html>"""
    return page.encode("utf-8")


def _cleanup_flow(cid: str) -> None:
    with _FLOWS_LOCK:
        old = _ACTIVE_FLOWS.pop(cid, None)
    if old:
        done_ev = old.get("done")
        if done_ev is not None:
            done_ev.set()


def start_oauth(connector_id: str, mcp_url: str = "", name: str = "") -> dict[str, Any]:
    """Start RFC-compliant OAuth 2.1 + PKCE + Dynamic Client Registration flow."""
    cid = _validate_id(connector_id)
    preset = OFFICIAL_BY_ID.get(cid)
    target_url = _validate_https_url(mcp_url or (preset["url"] if preset else ""))
    display_name = (name or (preset["name"] if preset else cid.replace("-", " ").replace("_", " ").title())).strip()

    # Stop any stale flow for this connector
    _cleanup_flow(cid)

    # 1. Discover OAuth 2.1 metadata
    meta = discover_oauth_metadata(target_url)

    # 2. Spin up local loopback callback server on an ephemeral port (RFC 8252)
    flow_state: dict[str, Any] = {
        "connector_id": cid,
        "name": display_name,
        "url": target_url,
        "status": "pending",
        "error": "",
        "done": threading.Event(),
    }

    code_verifier = secrets.token_urlsafe(48)
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    oauth_state = secrets.token_urlsafe(24)

    class CallbackHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/callback":
                self.send_response(404)
                self.end_headers()
                return
            qs = urllib.parse.parse_qs(parsed.query)
            err = (qs.get("error") or [""])[0]
            err_desc = (qs.get("error_description") or [""])[0]
            got_state = (qs.get("state") or [""])[0]
            auth_code = (qs.get("code") or [""])[0]

            if err:
                msg = err_desc or err
                flow_state["status"] = "error"
                flow_state["error"] = msg
                deep = f"freedroid://auth-callback?source=mcp_oauth&connector={urllib.parse.quote(cid)}&status=error"
                body = _callback_html("Connection cancelled", msg, deep, ok=False)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                flow_state["done"].set()
                return

            if not auth_code or not hmac.compare_digest(got_state, oauth_state):
                flow_state["status"] = "error"
                flow_state["error"] = "Invalid OAuth state or missing authorization code."
                deep = f"freedroid://auth-callback?source=mcp_oauth&connector={urllib.parse.quote(cid)}&status=error"
                body = _callback_html("Verification failed", flow_state["error"], deep, ok=False)
                self.send_response(400)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                flow_state["done"].set()
                return

            try:
                tok_data = _exchange_code(
                    meta["token_endpoint"],
                    code=auth_code,
                    redirect_uri=flow_state["redirect_uri"],
                    client_id=flow_state["client_id"],
                    code_verifier=code_verifier,
                    client_secret=flow_state.get("client_secret", ""),
                    resource=meta["resource"],
                )
                expires_in = int(tok_data.get("expires_in") or 3600)
                bundle = {
                    "access_token": str(tok_data["access_token"]),
                    "refresh_token": str(tok_data.get("refresh_token") or ""),
                    "expires_at": int(time.time()) + max(60, expires_in),
                    "client_secret": flow_state.get("client_secret", ""),
                }
                _save_secret_bundle(cid, bundle)

                with _STATE_LOCK:
                    m = _read_meta()
                    conns = m.setdefault("connectors", {})
                    conns[cid] = {
                        "id": cid,
                        "name": display_name,
                        "url": target_url,
                        "resource": meta["resource"],
                        "token_endpoint": meta["token_endpoint"],
                        "client_id": flow_state["client_id"],
                        "connected_at": int(time.time()),
                        "enabled": True,
                        "custom": cid not in OFFICIAL_BY_ID,
                    }
                    _write_meta(m)

                flow_state["status"] = "connected"
                deep = f"freedroid://auth-callback?source=mcp_oauth&connector={urllib.parse.quote(cid)}&status=ok"
                body = _callback_html(
                    f"Connected to {display_name}",
                    "Sign-in complete. Returning you to FreeDroid…",
                    deep,
                    ok=True,
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception as exc:
                flow_state["status"] = "error"
                flow_state["error"] = str(exc)
                deep = f"freedroid://auth-callback?source=mcp_oauth&connector={urllib.parse.quote(cid)}&status=error"
                body = _callback_html("Connection failed", str(exc), deep, ok=False)
                self.send_response(500)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                flow_state["done"].set()

    # 3. Client registration hierarchy (MCP 2026 spec): CIMD first -> DCR fallback
    cimd_url = os.environ.get("FREEDROID_MCP_CIMD_URL", DEFAULT_CIMD_URL).strip()
    use_cimd = bool(meta.get("client_id_metadata_document_supported") and cimd_url.startswith("https://"))
    registration_mode = "dcr"
    srv = None

    if use_cimd:
        try:
            srv = HTTPServer(("127.0.0.1", CIMD_CALLBACK_PORT), CallbackHandler)
            port = CIMD_CALLBACK_PORT
            redirect_uri = f"http://127.0.0.1:{port}/callback"
            reg = {"client_id": cimd_url, "client_secret": ""}
            registration_mode = "cimd"
        except OSError:
            srv = None

    if srv is None:
        srv = HTTPServer(("127.0.0.1", 0), CallbackHandler)
        port = srv.server_address[1]
        redirect_uri = f"http://127.0.0.1:{port}/callback"
        try:
            reg = register_dynamic_client(meta["registration_endpoint"], redirect_uri)
        except RuntimeError as first_err:
            if any(k in str(first_err).lower() for k in ("redirect", "localhost", "127.0.0.1")):
                alt_uri = f"http://localhost:{port}/callback"
                try:
                    reg = register_dynamic_client(meta["registration_endpoint"], alt_uri)
                    redirect_uri = alt_uri
                except Exception:
                    srv.server_close()
                    raise first_err from None
            else:
                srv.server_close()
                raise
        except Exception:
            srv.server_close()
            raise

    flow_state["server"] = srv
    flow_state["redirect_uri"] = redirect_uri
    flow_state["client_id"] = reg["client_id"]
    flow_state["client_secret"] = reg.get("client_secret", "")
    flow_state["registration_mode"] = registration_mode

    # 4. Run callback server in background thread with automatic 5-minute timeout
    def _run_server():
        try:
            srv.timeout = 0.25
            deadline = time.time() + _OAUTH_TIMEOUT_S
            while not flow_state["done"].is_set() and time.time() < deadline:
                srv.handle_request()
        finally:
            try:
                srv.server_close()
            except Exception:
                pass

    th = threading.Thread(target=_run_server, daemon=True)
    th.start()

    with _FLOWS_LOCK:
        _ACTIVE_FLOWS[cid] = flow_state

    # 5. Build OAuth 2.1 + PKCE Authorization URL
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": reg["client_id"],
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": oauth_state,
        "resource": meta["resource"],
    }
    if meta.get("scopes_supported"):
        # Include advertised scopes if concise
        sc = [s for s in meta["scopes_supported"] if isinstance(s, str) and s.strip()]
        if sc and len(" ".join(sc)) <= 240:
            params["scope"] = " ".join(sc)

    sep = "&" if "?" in meta["authorization_endpoint"] else "?"
    auth_url = f"{meta['authorization_endpoint']}{sep}{urllib.parse.urlencode(params)}"

    return {
        "connector_id": cid,
        "name": display_name,
        "auth_url": auth_url,
        "redirect_uri": redirect_uri,
        "registration_mode": registration_mode,
        "expires_in": _OAUTH_TIMEOUT_S,
    }


def flow_status(connector_id: str) -> dict[str, Any]:
    cid = _validate_id(connector_id)
    with _FLOWS_LOCK:
        fl = _ACTIVE_FLOWS.get(cid)
    if fl:
        return {"connector_id": cid, "status": fl["status"], "error": fl["error"]}
    connected = bool(_load_secret_bundle(cid).get("access_token"))
    return {"connector_id": cid, "status": "connected" if connected else "idle", "error": ""}


def disconnect(connector_id: str) -> dict[str, Any]:
    cid = _validate_id(connector_id)
    _cleanup_flow(cid)
    _save_secret_bundle(cid, None)
    with _STATE_LOCK:
        meta = _read_meta()
        conns = meta.get("connectors")
        if isinstance(conns, dict):
            conns.pop(cid, None)
        _write_meta(meta)
    return {"connector_id": cid, "connected": False}


def toggle(connector_id: str, enabled: bool) -> dict[str, Any]:
    cid = _validate_id(connector_id)
    with _STATE_LOCK:
        meta = _read_meta()
        conns = meta.setdefault("connectors", {})
        if cid in conns and isinstance(conns[cid], dict):
            conns[cid]["enabled"] = bool(enabled)
            _write_meta(meta)
            return {"connector_id": cid, "enabled": bool(enabled)}
    raise ValueError(f"Connector {cid!r} is not connected.")


def list_connectors() -> list[dict[str, Any]]:
    """Return official + custom OAuth MCP connectors with live connection status (zero secrets)."""
    with _STATE_LOCK:
        meta = _read_meta()
        saved = meta.get("connectors") if isinstance(meta.get("connectors"), dict) else {}

    out: list[dict[str, Any]] = []
    seen = set()

    for preset in OFFICIAL_MCP_CONNECTORS:
        cid = preset["id"]
        seen.add(cid)
        entry = saved.get(cid) if isinstance(saved.get(cid), dict) else None
        has_token = bool(entry and _load_secret_bundle(cid).get("access_token"))
        out.append({
            **preset,
            "connected": has_token,
            "enabled": bool(entry.get("enabled", True)) if has_token and entry else False,
            "connected_at": entry.get("connected_at") if has_token and entry else None,
            "custom": False,
        })

    for cid, entry in saved.items():
        if cid in seen or not isinstance(entry, dict):
            continue
        has_token = bool(_load_secret_bundle(cid).get("access_token"))
        if not has_token:
            continue
        parsed = urllib.parse.urlparse(str(entry.get("url") or ""))
        out.append({
            "id": cid,
            "name": str(entry.get("name") or cid.title()),
            "category": "Custom OAuth",
            "url": str(entry.get("url") or ""),
            "domain": parsed.hostname or "",
            "description": f"Custom remote MCP server ({parsed.hostname or entry.get('url')})",
            "connected": True,
            "enabled": bool(entry.get("enabled", True)),
            "connected_at": entry.get("connected_at"),
            "custom": True,
        })
    return out


def connected_mcp_servers() -> dict[str, dict[str, Any]]:
    """Return MCP server specs for all connected & enabled OAuth connectors (merged into mcp.servers)."""
    with _STATE_LOCK:
        meta = _read_meta()
        saved = meta.get("connectors") if isinstance(meta.get("connectors"), dict) else {}

    specs: dict[str, dict[str, Any]] = {}
    for cid, entry in saved.items():
        if not isinstance(entry, dict) or not entry.get("enabled", True):
            continue
        if not entry.get("url"):
            continue
        if not _load_secret_bundle(cid).get("access_token"):
            continue
        specs[cid] = {
            "url": str(entry["url"]),
            "oauth_id": cid,
            "_oauth_connector": True,
        }
    return specs
