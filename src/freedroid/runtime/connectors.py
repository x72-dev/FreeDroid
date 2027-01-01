"""Composio-powered Connectors Hub for FreeDroid (Zero-Key-Exposure, stdlib-only).

Replaces manual per-service API token forms with a single official Composio v3/v3.1
integration giving users 1,000+ apps, official app logos, and 1-click OAuth Connect
Links that deep-link straight back into FreeDroid (`freedroid://auth-callback`).

Security invariants:
- The single `COMPOSIO_API_KEY` is stored exclusively in the Android Keystore Vault
  (or a `0600` desktop fallback outside `connectors.json`) and is NEVER written to
  `connectors.json`, NEVER returned to the web UI, and registered for live redaction.
- Uses Python stdlib (`urllib.request`, `ssl`, `json`) + `certifi` only so APK size
  stays minimal on Android Chaquopy.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from freedroid.runtime.auth import home
from freedroid.runtime import mobile_vault

COMPOSIO_BASE_URL = "https://backend.composio.dev"
COMPOSIO_CONNECT_MCP_URL = "https://connect.composio.dev/mcp"
COMPOSIO_DASHBOARD_URL = "https://platform.composio.dev/settings"
COMPOSIO_CONSUMER_DASHBOARD_URL = "https://dashboard.composio.dev"
COMPOSIO_VAULT_KEY = "COMPOSIO_API_KEY"
DEFAULT_CALLBACK_URL = "freedroid://auth-callback?source=composio"
MAX_OUTPUT_CHARS = 24_000
DEFAULT_TIMEOUT_S = 25

_STATE_LOCK = threading.RLock()
_SLUG_RE = re.compile(r"^[a-zA-Z0-9_-]{1,80}$")

# Curated popular slugs shown first when no search query is active
POPULAR_TOOLKITS = [
    "github",
    "gmail",
    "googledrive",
    "googlecalendar",
    "googledocs",
    "googlesheets",
    "notion",
    "slack",
    "linear",
    "jira",
    "vercel",
    "supabase",
    "shopify",
    "discord",
    "figma",
    "trello",
    "airtable",
    "hubspot",
    "stripe",
    "twitter",
]


def _state_path() -> Path:
    return home() / "connectors.json"


def _fallback_secrets_path() -> Path:
    return home() / "connector_secrets.json"


def _ssl_context() -> ssl.SSLContext:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _read_state() -> dict[str, Any]:
    p = _state_path()
    try:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def _write_state(data: dict[str, Any]) -> None:
    p = _state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def _read_fallback_secrets() -> dict[str, str]:
    p = _fallback_secrets_path()
    try:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items() if isinstance(v, str)}
    except Exception:
        pass
    return {}


def _write_fallback_secrets(data: dict[str, str]) -> None:
    p = _fallback_secrets_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


def _get_api_key() -> str:
    if mobile_vault.is_mobile_vault_active():
        return (mobile_vault.get_api_keys().get(COMPOSIO_VAULT_KEY) or "").strip()
    return (_read_fallback_secrets().get(COMPOSIO_VAULT_KEY) or os.environ.get(COMPOSIO_VAULT_KEY) or "").strip()


def _set_api_key(value: str) -> None:
    clean = value.strip()
    if mobile_vault.is_mobile_vault_active():
        mobile_vault.set_api_key(COMPOSIO_VAULT_KEY, clean if clean else None)
        return
    with _STATE_LOCK:
        sec = _read_fallback_secrets()
        if clean:
            sec[COMPOSIO_VAULT_KEY] = clean
        else:
            sec.pop(COMPOSIO_VAULT_KEY, None)
        _write_fallback_secrets(sec)


def _mask_secret(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return "•" * len(value)
    return f"{value[:4]}••••{value[-4:]}"


def _ensure_user_id(state: dict[str, Any]) -> str:
    uid = str(state.get("user_id") or "").strip()
    if not uid:
        uid = f"freedroid-{secrets.token_hex(5)}"
        state["user_id"] = uid
        _write_state(state)
    return uid


def _sanitize_slug(slug: str) -> str:
    clean = (slug or "").strip().lower()
    if not _SLUG_RE.match(clean):
        raise ValueError(f"Invalid toolkit slug: {slug!r}")
    return clean


def _truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n… [truncated {len(text) - limit} chars]"



def is_consumer_mcp_key(api_key: str | None = None) -> bool:
    """Return True if the configured key is a Composio Connect consumer key (`ck_...`)."""
    k = (api_key if api_key is not None else _get_api_key()).strip()
    return k.startswith("ck_")


def get_consumer_mcp_headers() -> dict[str, str]:
    """Return Vault-backed auth headers for https://connect.composio.dev/mcp when using a `ck_` key."""
    k = _get_api_key()
    if k.startswith("ck_"):
        return {"x-consumer-api-key": k}
    return {}


def connected_composio_mcp_servers() -> dict[str, dict[str, Any]]:
    """Expose Composio Connect MCP (`https://connect.composio.dev/mcp`) to the native `mcp` tool when a `ck_` key is active."""
    st = get_status()
    if not (st.get("configured") and st.get("enabled") and st.get("mode") == "connect_mcp"):
        return {}
    return {
        "composio": {
            "url": COMPOSIO_CONNECT_MCP_URL,
            "_composio_consumer_mcp": True,
        }
    }


def _composio_request(
    method: str,
    path: str,
    *,
    query: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
    timeout: int = DEFAULT_TIMEOUT_S,
    api_key: str | None = None,
) -> Any:
    key = (api_key if api_key is not None else _get_api_key()).strip()
    if not key:
        raise ValueError("Composio API key is not configured. Open Settings → Connectors to add your key.")

    url = f"{COMPOSIO_BASE_URL}{path}"
    if query:
        pairs: list[tuple[str, str]] = []
        for k, v in query.items():
            if v is None or v == "":
                continue
            if isinstance(v, (list, tuple)):
                for item in v:
                    if item is not None and str(item) != "":
                        pairs.append((k, str(item)))
            else:
                pairs.append((k, str(v)))
        if pairs:
            url = f"{url}?{urllib.parse.urlencode(pairs)}"

    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {
        "x-api-key": key,
        "Accept": "application/json",
        "User-Agent": "FreeDroid/0.3.1",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        raw_err = ""
        try:
            raw_err = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        msg = f"Composio API HTTP {e.code}"
        try:
            parsed = json.loads(raw_err) if raw_err else {}
            if isinstance(parsed, dict):
                err_obj = parsed.get("error")
                detail = (
                    (err_obj.get("message") if isinstance(err_obj, dict) else None)
                    or parsed.get("message")
                    or parsed.get("detail")
                    or (err_obj if isinstance(err_obj, str) else None)
                )
                if detail:
                    msg = f"{msg}: {detail}"
        except Exception:
            if raw_err:
                msg = f"{msg}: {raw_err[:240]}"
        if e.code == 401:
            msg = "Invalid Composio API key (HTTP 401). Use a Connect key (ck_...) from dashboard.composio.dev or a Project key (ak_...) from platform.composio.dev/settings."
        elif e.code == 403 and "auth_configs" in path:
            msg += " (Make sure you are using a full-access project API key.)"
        raise RuntimeError(msg) from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"Could not reach Composio API: {e.reason}") from e


def get_status() -> dict[str, Any]:
    with _STATE_LOCK:
        state = _read_state()
        uid = _ensure_user_id(state)
        key = _get_api_key()
        configured = bool(key)
        enabled = bool(state.get("enabled", True)) if configured else False
        cached_apps = state.get("connected_apps")
        if not isinstance(cached_apps, list):
            cached_apps = []
        mode = "connect_mcp" if is_consumer_mcp_key(key) else "rest_v3"
        return {
            "provider": "composio",
            "mode": mode,
            "configured": configured,
            "enabled": enabled,
            "user_id": uid,
            "has_key": configured,
            "masked_key": _mask_secret(key),
            "dashboard_url": COMPOSIO_CONSUMER_DASHBOARD_URL if mode == "connect_mcp" else COMPOSIO_DASHBOARD_URL,
            "connect_mcp_url": COMPOSIO_CONNECT_MCP_URL,
            "callback_url": DEFAULT_CALLBACK_URL,
            "connected_apps": cached_apps,
            "vault_backed": mobile_vault.is_mobile_vault_active(),
        }


def save_config(
    api_key: str | None = None,
    user_id: str | None = None,
    enabled: bool | None = None,
) -> dict[str, Any]:
    with _STATE_LOCK:
        state = _read_state()
        state["provider"] = "composio"
        if api_key is not None and api_key.strip():
            _set_api_key(api_key.strip())
        if user_id is not None and user_id.strip():
            clean_uid = user_id.strip()[:120]
            state["user_id"] = clean_uid
        else:
            _ensure_user_id(state)
        has_key = bool(_get_api_key())
        if enabled is not None:
            state["enabled"] = bool(enabled) and has_key
        elif has_key:
            state["enabled"] = True
        else:
            state["enabled"] = False
        _write_state(state)
    return get_status()


def disconnect_composio() -> dict[str, Any]:
    with _STATE_LOCK:
        _set_api_key("")
        state = _read_state()
        state["enabled"] = False
        state["connected_apps"] = []
        _write_state(state)
    return get_status()


def test_connection() -> dict[str, Any]:
    status = get_status()
    if not status["configured"]:
        return {"ok": False, "detail": "Add your Composio API key first."}
    if status.get("mode") == "connect_mcp":
        try:
            from freedroid import mcp as _mcp
            spec = {"url": COMPOSIO_CONNECT_MCP_URL, "_composio_consumer_mcp": True}
            with _mcp.Client("composio", spec) as client:
                found = client.tools()
            return {
                "ok": True,
                "mode": "connect_mcp",
                "tools": len(found),
                "detail": f"Connected to Composio Connect MCP ({len(found)} tool{'s' if len(found) != 1 else ''} ready).",
            }
        except Exception as e:
            return {"ok": False, "mode": "connect_mcp", "detail": str(e)}
    try:
        res = _composio_request("GET", "/api/v3/toolkits", query={"limit": 1})
        items = res.get("items") if isinstance(res, dict) else None
        count = len(items) if isinstance(items, list) else 0
        accounts = list_connected_accounts()
        active_n = sum(1 for a in accounts if a.get("active"))
        return {
            "ok": True,
            "detail": f"Connected to Composio ({active_n} active app{'s' if active_n != 1 else ''}).",
            "active_count": active_n,
            "sample_toolkits": count,
        }
    except Exception as e:
        return {"ok": False, "detail": str(e)}


def _normalize_account(item: dict[str, Any]) -> dict[str, Any]:
    tk = item.get("toolkit") if isinstance(item.get("toolkit"), dict) else {}
    slug = str(tk.get("slug") or item.get("toolkit_slug") or "").strip().lower()
    ac = item.get("auth_config") if isinstance(item.get("auth_config"), dict) else {}
    st = str(item.get("status") or "").upper()
    return {
        "id": str(item.get("id") or ""),
        "toolkit_slug": slug,
        "status": st,
        "active": st == "ACTIVE",
        "auth_scheme": str(ac.get("auth_scheme") or item.get("authScheme") or ""),
        "auth_config_id": str(ac.get("id") or ""),
        "is_composio_managed": bool(ac.get("is_composio_managed", False)),
        "user_id": str(item.get("user_id") or ""),
        "alias": str(item.get("alias") or ""),
    }


def _cache_connected_apps(accounts: list[dict[str, Any]]) -> None:
    active = []
    seen = set()
    for a in accounts:
        slug = a.get("toolkit_slug") or ""
        if a.get("active") and slug and slug not in seen:
            seen.add(slug)
            active.append({"slug": slug, "account_id": a.get("id") or ""})
    with _STATE_LOCK:
        state = _read_state()
        state["connected_apps"] = active
        _write_state(state)


def list_connected_accounts() -> list[dict[str, Any]]:
    status = get_status()
    if not status["configured"]:
        return []
    res = _composio_request(
        "GET",
        "/api/v3/connected_accounts",
        query={"user_ids": status["user_id"], "limit": 100},
    )
    raw_items = res.get("items") if isinstance(res, dict) else []
    if not isinstance(raw_items, list):
        raw_items = []
    accounts = [_normalize_account(i) for i in raw_items if isinstance(i, dict)]
    _cache_connected_apps(accounts)
    return accounts


def _normalize_toolkit(item: dict[str, Any], account_by_slug: dict[str, dict[str, Any]]) -> dict[str, Any]:
    slug = str(item.get("slug") or "").strip().lower()
    meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
    logo = str(meta.get("logo") or item.get("logo") or "").strip()
    desc = str(meta.get("description") or item.get("description") or "").strip()
    cats_raw = meta.get("categories") or item.get("categories") or []
    cats: list[str] = []
    if isinstance(cats_raw, list):
        for c in cats_raw:
            if isinstance(c, dict) and c.get("name"):
                cats.append(str(c["name"]))
            elif isinstance(c, str) and c.strip():
                cats.append(c.strip())
    acc = account_by_slug.get(slug)
    return {
        "slug": slug,
        "name": str(item.get("name") or slug.title()),
        "logo": logo,
        "description": desc,
        "categories": cats[:3],
        "auth_schemes": item.get("auth_schemes") or [],
        "composio_managed": bool(item.get("composio_managed_auth_schemes")),
        "no_auth": bool(item.get("no_auth", False)),
        "connected": bool(acc and acc.get("active")),
        "connection_status": acc.get("status", "") if acc else "",
        "connected_account_id": acc.get("id", "") if acc else "",
    }


def list_toolkits(search: str = "", limit: int = 48, category: str = "") -> dict[str, Any]:
    if is_consumer_mcp_key():
        return {
            "items": [],
            "mode": "connect_mcp",
            "dashboard_url": COMPOSIO_CONSUMER_DASHBOARD_URL,
            "connect_mcp_url": COMPOSIO_CONNECT_MCP_URL,
            "detail": "Composio Connect MCP key (ck_) active. Manage Shopify & 1,000+ apps at dashboard.composio.dev — your agent uses them live via mcp(server='composio').",
        }
    status = get_status()
    if not status["configured"]:
        return {"configured": False, "toolkits": [], "accounts": []}

    accounts = list_connected_accounts()
    account_by_slug: dict[str, dict[str, Any]] = {}
    for acc in accounts:
        slug = acc["toolkit_slug"]
        if not slug:
            continue
        # Prefer ACTIVE account over INITIALIZING/EXPIRED
        if slug not in account_by_slug or acc["active"]:
            account_by_slug[slug] = acc

    query: dict[str, Any] = {
        "sort_by": "usage",
        "limit": max(1, min(int(limit or 48), 100)),
    }
    if search.strip():
        query["search"] = search.strip()
    if category.strip():
        query["category"] = category.strip()

    res = _composio_request("GET", "/api/v3/toolkits", query=query)
    raw_items = res.get("items") if isinstance(res, dict) else []
    if not isinstance(raw_items, list):
        raw_items = []

    toolkits = [_normalize_toolkit(it, account_by_slug) for it in raw_items if isinstance(it, dict)]

    # Ensure any connected app not in the top page is still surfaced when browsing without search
    if not search.strip():
        present = {t["slug"] for t in toolkits}
        missing_connected = [s for s, a in account_by_slug.items() if a.get("active") and s not in present]
        for slug in missing_connected[:10]:
            try:
                single = _composio_request("GET", f"/api/v3/toolkits/{urllib.parse.quote(slug)}")
                if isinstance(single, dict) and single.get("slug"):
                    toolkits.insert(0, _normalize_toolkit(single, account_by_slug))
            except Exception:
                toolkits.insert(0, {
                    "slug": slug,
                    "name": slug.replace("_", " ").title(),
                    "logo": "",
                    "description": "Connected via Composio",
                    "categories": [],
                    "auth_schemes": [],
                    "composio_managed": True,
                    "no_auth": False,
                    "connected": True,
                    "connection_status": "ACTIVE",
                    "connected_account_id": account_by_slug[slug].get("id", ""),
                })

    return {
        "configured": True,
        "user_id": status["user_id"],
        "toolkits": toolkits,
        "accounts": accounts,
    }


def _find_or_create_auth_config(toolkit_slug: str) -> str:
    slug = _sanitize_slug(toolkit_slug)
    existing = _composio_request(
        "GET",
        "/api/v3/auth_configs",
        query={"toolkit_slug": slug, "limit": 20},
    )
    items = existing.get("items") if isinstance(existing, dict) else []
    if isinstance(items, list):
        # Prefer enabled Composio-managed auth config first, then any enabled config
        enabled_items = [
            it for it in items
            if isinstance(it, dict) and it.get("id") and str(it.get("status", "ENABLED")).upper() != "DISABLED"
        ]
        for it in enabled_items:
            if it.get("is_composio_managed"):
                return str(it["id"])
        if enabled_items:
            return str(enabled_items[0]["id"])

    # Auto-create a Composio-managed default auth config
    created = _composio_request(
        "POST",
        "/api/v3.1/auth_configs",
        body={
            "toolkit": {"slug": slug},
            "auth_config": {
                "type": "use_composio_managed_auth",
                "name": f"FreeDroid {slug}",
            },
        },
    )
    ac = created.get("auth_config") if isinstance(created, dict) else None
    ac_id = (ac.get("id") if isinstance(ac, dict) else None) or (created.get("id") if isinstance(created, dict) else None)
    if not ac_id:
        raise RuntimeError(f"Composio did not return an auth_config ID for {slug}.")
    return str(ac_id)


def create_connect_link(toolkit_slug: str, callback_url: str = "") -> dict[str, Any]:
    status = get_status()
    if not status["configured"]:
        raise ValueError("Composio API key is not configured.")
    slug = _sanitize_slug(toolkit_slug)
    ac_id = _find_or_create_auth_config(slug)
    cb = (callback_url or f"{DEFAULT_CALLBACK_URL}&toolkit={urllib.parse.quote(slug)}").strip()

    res = _composio_request(
        "POST",
        "/api/v3/connected_accounts/link",
        body={
            "auth_config_id": ac_id,
            "user_id": status["user_id"],
            "callback_url": cb,
        },
    )
    redirect_url = str(res.get("redirect_url") or res.get("redirectUrl") or "").strip()
    if not redirect_url:
        raise RuntimeError(f"Composio did not return a redirect_url for {slug}.")
    return {
        "toolkit_slug": slug,
        "auth_config_id": ac_id,
        "redirect_url": redirect_url,
        "connected_account_id": str(res.get("connected_account_id") or ""),
        "expires_at": str(res.get("expires_at") or ""),
    }


def disconnect_account(connected_account_id: str) -> dict[str, Any]:
    acc_id = (connected_account_id or "").strip()
    if not acc_id or not re.match(r"^[a-zA-Z0-9_-]{3,120}$", acc_id):
        raise ValueError("Invalid connected_account_id.")
    _composio_request("DELETE", f"/api/v3/connected_accounts/{urllib.parse.quote(acc_id)}")
    accounts = list_connected_accounts()
    return {"disconnected": acc_id, "accounts": accounts}


def search_tools(toolkit_slug: str = "", search: str = "", limit: int = 20) -> list[dict[str, Any]]:
    query: dict[str, Any] = {
        "toolkit_versions": "latest",
        "limit": max(1, min(int(limit or 20), 50)),
    }
    if toolkit_slug.strip():
        query["toolkit_slug"] = _sanitize_slug(toolkit_slug)
    if search.strip():
        query["search"] = search.strip()
    res = _composio_request("GET", "/api/v3/tools", query=query)
    items = res.get("items") if isinstance(res, dict) else []
    if not isinstance(items, list):
        items = []
    out: list[dict[str, Any]] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        params = it.get("input_parameters") if isinstance(it.get("input_parameters"), dict) else {}
        req_fields = params.get("required") if isinstance(params.get("required"), list) else []
        tk = it.get("toolkit") if isinstance(it.get("toolkit"), dict) else {}
        out.append({
            "slug": str(it.get("slug") or ""),
            "name": str(it.get("name") or ""),
            "toolkit": str(tk.get("slug") or it.get("toolkit_slug") or "").lower(),
            "description": str(it.get("description") or "")[:240],
            "required_params": req_fields,
        })
    return out


def get_tool_schema(tool_slug: str) -> dict[str, Any]:
    slug = (tool_slug or "").strip()
    if not slug or not re.match(r"^[a-zA-Z0-9_-]{2,140}$", slug):
        raise ValueError(f"Invalid tool_slug: {tool_slug!r}")
    res = _composio_request("GET", f"/api/v3/tools/{urllib.parse.quote(slug)}")
    if not isinstance(res, dict):
        raise RuntimeError(f"Unexpected response for tool {slug}")
    return {
        "slug": str(res.get("slug") or slug),
        "name": str(res.get("name") or ""),
        "description": str(res.get("description") or ""),
        "input_parameters": res.get("input_parameters") or {},
    }


def execute_tool(
    tool_slug: str,
    arguments: dict[str, Any] | None = None,
    connected_account_id: str = "",
) -> dict[str, Any]:
    status = get_status()
    if not status["configured"]:
        raise ValueError("Composio API key is not configured.")
    if not status["enabled"]:
        raise ValueError("Composio connectors are currently disabled in Settings → Connectors.")
    slug = (tool_slug or "").strip()
    if not slug or not re.match(r"^[a-zA-Z0-9_-]{2,140}$", slug):
        raise ValueError(f"Invalid tool_slug: {tool_slug!r}")

    body: dict[str, Any] = {
        "user_id": status["user_id"],
        "version": "latest",
        "arguments": arguments if isinstance(arguments, dict) else {},
    }
    if connected_account_id.strip():
        body["connected_account_id"] = connected_account_id.strip()

    res = _composio_request("POST", f"/api/v3.1/tools/execute/{urllib.parse.quote(slug)}", body=body)
    return res if isinstance(res, dict) else {"data": res}


def call_composio(
    action: str,
    toolkit_slug: str = "",
    tool_slug: str = "",
    search: str = "",
    arguments: dict[str, Any] | None = None,
    connected_account_id: str = "",
    limit: int = 20,
) -> str:
    """Unified entry point invoked by the AI agent's `composio` tool."""
    act = (action or "").strip().lower()
    status = get_status()
    if not status["configured"]:
        return "Composio is not configured yet. Ask the user to add their Composio API key in Settings → Connectors."
    if not status["enabled"]:
        return "Composio connectors are disabled. Ask the user to enable Composio in Settings → Connectors."
    if status.get("mode") == "connect_mcp":
        from freedroid import mcp as _mcp
        if act in ("list_connected", "search_tools"):
            return _mcp.call_mcp_tool("tools", server="composio")
        if act == "get_tool":
            return _mcp.call_mcp_tool("tools", server="composio", tool=str(tool_slug or ""))
        if act == "execute":
            return _mcp.call_mcp_tool(
                "call",
                server="composio",
                tool=str(tool_slug or ""),
                arguments=arguments if isinstance(arguments, dict) else {},
            )
        return _mcp.call_mcp_tool("tools", server="composio")

    try:
        if act == "list_connected":
            accounts = list_connected_accounts()
            active = [a for a in accounts if a.get("active")]
            return _truncate(json.dumps({"user_id": status["user_id"], "active_connections": active}, indent=2))
        if act == "search_tools":
            tools = search_tools(toolkit_slug=toolkit_slug, search=search, limit=limit)
            return _truncate(json.dumps({"tools": tools}, indent=2))
        if act == "get_tool":
            if not tool_slug.strip():
                return "Error: `tool_slug` is required for action `get_tool`."
            schema = get_tool_schema(tool_slug)
            return _truncate(json.dumps(schema, indent=2))
        if act == "execute":
            if not tool_slug.strip():
                return "Error: `tool_slug` is required for action `execute`."
            result = execute_tool(tool_slug, arguments=arguments, connected_account_id=connected_account_id)
            return _truncate(json.dumps(result, indent=2))
        if act == "connect_link":
            if not toolkit_slug.strip():
                return "Error: `toolkit_slug` is required for action `connect_link`."
            link = create_connect_link(toolkit_slug)
            return _truncate(json.dumps(link, indent=2))
        return (
            f"Unknown composio action: {action!r}. "
            "Use one of: list_connected, search_tools, get_tool, execute, connect_link."
        )
    except Exception as e:
        return f"Composio error ({act}): {e}"


def context_block() -> str:
    """Fast, offline-safe system prompt block describing Composio availability."""
    status = get_status()
    if not status["configured"] or not status["enabled"]:
        return ""
    apps = status.get("connected_apps") or []
    app_names = [str(a.get("slug")) for a in apps if isinstance(a, dict) and a.get("slug")]
    lines = [
        "<connectors>",
        "Composio is configured and enabled. Use the `composio` tool to interact with external apps via OAuth:",
        "- `list_connected`: inspect active OAuth connections",
        "- `search_tools`: find tool slugs for a toolkit (e.g. toolkit_slug='github' or 'gmail')",
        "- `get_tool`: inspect a tool's exact input schema before calling",
        "- `execute`: run a tool slug with structured `arguments`",
        "- `connect_link`: generate an official OAuth Connect Link if the user wants to connect a new app",
    ]
    if app_names:
        lines.append(f"Currently connected apps: {', '.join(app_names)}")
    else:
        lines.append("No apps connected yet — call `list_connected` to refresh or `connect_link` to help the user connect one.")
    lines.append("</connectors>")
    return "\n".join(lines)
