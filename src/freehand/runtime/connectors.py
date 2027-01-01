"""Built-in Connectors hub for FreeDroid (100% pure Python stdlib + certifi, Zero-Key-Exposure).

Supports 10 first-class connectors:
  github, google_workspace, notion, slack, linear, jira, vercel, supabase, postgres, shopify

Security guarantees:
- On Android, every secret field (tokens, API keys, Postgres URLs) is stored exclusively in
  Android Keystore via `mobile_vault.set_api_key(...)` and automatically redacted from outputs.
- Secrets are NEVER written to `config.json` or `connectors.json`, NEVER returned in plaintext
  to the WebView UI, and NEVER injected into bash/PRoot subprocess environments.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from freehand.runtime import auth, mobile_vault

_LOCK = threading.Lock()
MAX_RESULT_CHARS = 24_000
HTTP_TIMEOUT_S = 20.0
SHOPIFY_API_VERSION = "2025-01"


# ---------------------------------------------------------------------------
# Connector Registry & Schemas
# ---------------------------------------------------------------------------
CONNECTOR_SPECS: dict[str, dict[str, Any]] = {
    "github": {
        "id": "github",
        "name": "GitHub",
        "category": "Code & Cloud",
        "description": "Search code, inspect repos, issues, pull requests, and GitHub Actions runs.",
        "docs_url": "https://github.com/settings/tokens",
        "fields": [
            {"key": "token", "label": "Personal Access Token", "secret": True, "required": True, "placeholder": "github_pat_... or ghp_..."},
            {"key": "default_owner", "label": "Default Owner / Org (optional)", "secret": False, "required": False, "placeholder": "x72-dev"},
        ],
        "actions": [
            "list_repos", "get_repo", "list_issues", "get_issue", "create_issue",
            "add_comment", "list_prs", "search_code", "get_file", "list_workflows",
        ],
    },
    "google_workspace": {
        "id": "google_workspace",
        "name": "Google Workspace",
        "category": "Productivity",
        "description": "Read and search Gmail, Google Drive, Google Docs, and Google Calendar.",
        "docs_url": "https://developers.google.com/oauthplayground/",
        "fields": [
            {"key": "access_token", "label": "OAuth 2.0 Access Token", "secret": True, "required": True, "placeholder": "ya29...."},
            {"key": "refresh_token", "label": "Refresh Token (optional, for auto-refresh)", "secret": True, "required": False, "placeholder": "1//..."},
            {"key": "client_id", "label": "OAuth Client ID (optional)", "secret": False, "required": False, "placeholder": "xxxx.apps.googleusercontent.com"},
            {"key": "client_secret", "label": "OAuth Client Secret (optional)", "secret": True, "required": False, "placeholder": "GOCSPX-..."},
        ],
        "actions": [
            "gmail_search", "gmail_read", "gmail_draft",
            "drive_search", "drive_list", "docs_read",
            "calendar_list", "calendar_create",
        ],
    },
    "notion": {
        "id": "notion",
        "name": "Notion",
        "category": "Productivity",
        "description": "Search pages and databases, read blocks, query databases, and create pages.",
        "docs_url": "https://www.notion.so/profile/integrations",
        "fields": [
            {"key": "token", "label": "Internal Integration Secret", "secret": True, "required": True, "placeholder": "ntn_... or secret_..."},
        ],
        "actions": ["search", "get_page", "get_blocks", "query_database", "create_page"],
    },
    "slack": {
        "id": "slack",
        "name": "Slack",
        "category": "Productivity",
        "description": "List channels, read recent channel history, search messages, and post updates.",
        "docs_url": "https://api.slack.com/apps",
        "fields": [
            {"key": "token", "label": "Bot or User OAuth Token", "secret": True, "required": True, "placeholder": "xoxb-... or xoxp-..."},
        ],
        "actions": ["list_channels", "channel_history", "search_messages", "post_message"],
    },
    "linear": {
        "id": "linear",
        "name": "Linear",
        "category": "Code & Cloud",
        "description": "List teams, search and inspect issues, and create new Linear issues.",
        "docs_url": "https://linear.app/settings/api",
        "fields": [
            {"key": "api_key", "label": "Personal API Key", "secret": True, "required": True, "placeholder": "lin_api_..."},
        ],
        "actions": ["list_teams", "list_issues", "search_issues", "create_issue"],
    },
    "jira": {
        "id": "jira",
        "name": "Jira",
        "category": "Code & Cloud",
        "description": "Search issues with JQL, read ticket details, create issues, and add comments.",
        "docs_url": "https://id.atlassian.com/manage-profile/security/api-tokens",
        "fields": [
            {"key": "site_url", "label": "Atlassian Site URL", "secret": False, "required": True, "placeholder": "https://your-team.atlassian.net"},
            {"key": "email", "label": "Account Email", "secret": False, "required": True, "placeholder": "you@company.com"},
            {"key": "api_token", "label": "API Token", "secret": True, "required": True, "placeholder": "ATATT3x..."},
        ],
        "actions": ["search_issues", "get_issue", "create_issue", "add_comment"],
    },
    "vercel": {
        "id": "vercel",
        "name": "Vercel",
        "category": "Code & Cloud",
        "description": "Inspect projects, deployments, build status, and deployment event logs.",
        "docs_url": "https://vercel.com/account/tokens",
        "fields": [
            {"key": "token", "label": "Access Token", "secret": True, "required": True, "placeholder": "vercel_..."},
            {"key": "team_id", "label": "Team ID (optional)", "secret": False, "required": False, "placeholder": "team_..."},
        ],
        "actions": ["list_projects", "list_deployments", "get_deployment", "deployment_events"],
    },
    "supabase": {
        "id": "supabase",
        "name": "Supabase",
        "category": "Data & Commerce",
        "description": "Query tables via PostgREST, insert rows, invoke RPC functions, and list storage buckets.",
        "docs_url": "https://supabase.com/dashboard/project/_/settings/api",
        "fields": [
            {"key": "project_url", "label": "Project URL", "secret": False, "required": True, "placeholder": "https://xxxx.supabase.co"},
            {"key": "api_key", "label": "API Key (anon or service_role)", "secret": True, "required": True, "placeholder": "eyJ... or sb_..."},
        ],
        "actions": ["query_table", "insert_row", "rpc", "list_buckets"],
    },
    "postgres": {
        "id": "postgres",
        "name": "PostgreSQL",
        "category": "Data & Commerce",
        "description": "Inspect tables/schemas and run SQL queries via pure-Python Postgres wire protocol.",
        "docs_url": "https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING",
        "fields": [
            {"key": "connection_url", "label": "Connection URL", "secret": True, "required": True, "placeholder": "postgresql://user:pass@host:5432/dbname?sslmode=require"},
            {"key": "read_only", "label": "Read-only mode (true/false)", "secret": False, "required": False, "placeholder": "true"},
        ],
        "actions": ["list_tables", "describe_table", "query"],
    },
    "shopify": {
        "id": "shopify",
        "name": "Shopify",
        "category": "Data & Commerce",
        "description": "Read shop info, products, orders, customers, and inventory levels via Admin API.",
        "docs_url": "https://help.shopify.com/en/manual/apps/app-types/custom-apps",
        "fields": [
            {"key": "shop_domain", "label": "Store Domain", "secret": False, "required": True, "placeholder": "my-store.myshopify.com"},
            {"key": "access_token", "label": "Admin API Access Token", "secret": True, "required": True, "placeholder": "shpat_..."},
        ],
        "actions": ["shop_info", "list_products", "search_products", "list_orders", "list_customers", "inventory_levels"],
    },
}


# ---------------------------------------------------------------------------
# Storage & Zero-Key-Exposure Secret Vault
# ---------------------------------------------------------------------------
def _state_path() -> Path:
    return auth.home() / "connectors.json"


def _desktop_secrets_path() -> Path:
    return auth.home() / "connector_secrets.json"


def _vault_key(cid: str, field: str) -> str:
    return f"CONNECTOR_{cid.upper()}_{field.upper()}"


def _read_state() -> dict[str, Any]:
    try:
        data = json.loads(_state_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_state(data: dict[str, Any]) -> None:
    path = _state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def _read_desktop_secrets() -> dict[str, str]:
    try:
        data = json.loads(_desktop_secrets_path().read_text(encoding="utf-8"))
        return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_desktop_secrets(data: dict[str, str]) -> None:
    path = _desktop_secrets_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)


def _get_secret(cid: str, field: str) -> str:
    vkey = _vault_key(cid, field)
    if mobile_vault.is_mobile_vault_active():
        return mobile_vault.get_api_keys().get(vkey, "")
    return _read_desktop_secrets().get(vkey, "")


def _set_secret(cid: str, field: str, value: str | None) -> None:
    vkey = _vault_key(cid, field)
    clean = value.strip() if isinstance(value, str) and value.strip() else None
    if mobile_vault.is_mobile_vault_active():
        mobile_vault.set_api_key(vkey, clean)
        return
    all_s = _read_desktop_secrets()
    if clean is None:
        all_s.pop(vkey, None)
    else:
        all_s[vkey] = clean
    _write_desktop_secrets(all_s)


def _mask_secret(val: str) -> str:
    if not val:
        return ""
    if len(val) <= 8:
        return "••••"
    return f"{val[:4]}••••{val[-4:]}"


def _resolved_config(cid: str) -> tuple[dict[str, str], bool]:
    spec = CONNECTOR_SPECS[cid]
    state = _read_state().get(cid) or {}
    public_vals = state.get("fields") if isinstance(state.get("fields"), dict) else {}
    out: dict[str, str] = {}
    for f in spec["fields"]:
        key = f["key"]
        if f["secret"]:
            out[key] = _get_secret(cid, key)
        else:
            out[key] = str(public_vals.get(key) or "").strip()
    configured = all(bool(out.get(f["key"])) for f in spec["fields"] if f.get("required"))
    return out, configured


def list_connectors() -> list[dict[str, Any]]:
    """Return all built-in connectors with safe metadata (never plaintext secrets)."""
    state = _read_state()
    vault_keys = mobile_vault.get_api_keys() if mobile_vault.is_mobile_vault_active() else _read_desktop_secrets()
    rows: list[dict[str, Any]] = []
    for cid, spec in CONNECTOR_SPECS.items():
        saved = state.get(cid) if isinstance(state.get(cid), dict) else {}
        public_vals = saved.get("fields") if isinstance(saved.get("fields"), dict) else {}
        field_views = []
        configured = True
        for f in spec["fields"]:
            key = f["key"]
            if f["secret"]:
                raw = vault_keys.get(_vault_key(cid, key), "")
                has_val = bool(raw)
                field_views.append({
                    **f,
                    "has_value": has_val,
                    "masked": _mask_secret(raw) if has_val else "",
                    "value": "",
                })
                if f.get("required") and not has_val:
                    configured = False
            else:
                val = str(public_vals.get(key) or "").strip()
                field_views.append({
                    **f,
                    "has_value": bool(val),
                    "masked": "",
                    "value": val,
                })
                if f.get("required") and not val:
                    configured = False
        enabled = bool(saved.get("enabled", False)) and configured
        rows.append({
            "id": cid,
            "name": spec["name"],
            "category": spec["category"],
            "description": spec["description"],
            "docs_url": spec["docs_url"],
            "actions": list(spec["actions"]),
            "fields": field_views,
            "configured": configured,
            "enabled": enabled,
            "last_test": saved.get("last_test") if isinstance(saved.get("last_test"), dict) else None,
        })
    return rows


def save_connector(cid: str, fields: dict[str, Any], enabled: bool | None = None) -> dict[str, Any]:
    """Save connector public fields + vaulted secrets and return updated connector view."""
    if cid not in CONNECTOR_SPECS:
        raise ValueError(f"Unknown connector: {cid}")
    spec = CONNECTOR_SPECS[cid]
    with _LOCK:
        state = _read_state()
        entry = state.get(cid) if isinstance(state.get(cid), dict) else {}
        public_vals = dict(entry.get("fields") or {}) if isinstance(entry.get("fields"), dict) else {}
        for f in spec["fields"]:
            key = f["key"]
            if key not in fields:
                continue
            raw = fields[key]
            val = str(raw).strip() if raw is not None else ""
            if f["secret"]:
                # Empty string on edit preserves existing secret unless explicitly cleared via disconnect
                if val:
                    _set_secret(cid, key, val)
            else:
                public_vals[key] = val
        entry["fields"] = public_vals
        state[cid] = entry
        _write_state(state)
        _, configured = _resolved_config(cid)
        if enabled is not None:
            entry["enabled"] = bool(enabled) and configured
        elif configured:
            entry["enabled"] = True
        state[cid] = entry
        _write_state(state)
    return next(r for r in list_connectors() if r["id"] == cid)


def toggle_connector(cid: str, enabled: bool) -> dict[str, Any]:
    if cid not in CONNECTOR_SPECS:
        raise ValueError(f"Unknown connector: {cid}")
    with _LOCK:
        state = _read_state()
        entry = state.get(cid) if isinstance(state.get(cid), dict) else {}
        _, configured = _resolved_config(cid)
        if enabled and not configured:
            raise ValueError(f"Configure {CONNECTOR_SPECS[cid]['name']} credentials before enabling it.")
        entry["enabled"] = bool(enabled)
        state[cid] = entry
        _write_state(state)
    return next(r for r in list_connectors() if r["id"] == cid)


def disconnect_connector(cid: str) -> dict[str, Any]:
    if cid not in CONNECTOR_SPECS:
        raise ValueError(f"Unknown connector: {cid}")
    spec = CONNECTOR_SPECS[cid]
    with _LOCK:
        for f in spec["fields"]:
            if f["secret"]:
                _set_secret(cid, f["key"], None)
        state = _read_state()
        state.pop(cid, None)
        _write_state(state)
    return next(r for r in list_connectors() if r["id"] == cid)


def context_block() -> str:
    """Compact prompt block listing ONLY enabled & configured connectors for the model."""
    active = [c for c in list_connectors() if c["enabled"] and c["configured"]]
    if not active:
        return ""
    lines = [
        "<connectors>",
        "Connected external services available via the `connector` tool (`connector(name, action, params)`):",
    ]
    for c in active:
        lines.append(f"- {c['id']} ({c['name']}): actions = {', '.join(c['actions'])}")
    lines.append("</connectors>")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTTP Helper (certifi SSL, JSON)
# ---------------------------------------------------------------------------
def _ssl_context() -> ssl.SSLContext:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _api_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: Any = None,
    timeout: float = HTTP_TIMEOUT_S,
) -> Any:
    req_headers = {"Accept": "application/json", "User-Agent": "FreeDroid-Connectors/1.0", **(headers or {})}
    raw_body: bytes | None = None
    if body is not None:
        raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=raw_body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            text = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
            return json.loads(text) if text.strip() else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read(4096).decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code}: {detail[:500]}") from None


def _clip_json(obj: Any) -> str:
    text = json.dumps(obj, indent=2, ensure_ascii=False)
    if len(text) > MAX_RESULT_CHARS:
        return text[:MAX_RESULT_CHARS] + f"\n... [truncated {len(text) - MAX_RESULT_CHARS:,} chars]"
    return text


# ---------------------------------------------------------------------------
# Pure-Python PostgreSQL v3 Wire Protocol Client (stdlib only!)
# ---------------------------------------------------------------------------
def _pg_pack(msg_type: bytes, payload: bytes) -> bytes:
    return msg_type + struct.pack("!I", len(payload) + 4) + payload


def _pg_recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("PostgreSQL server closed connection unexpectedly.")
        buf.extend(chunk)
    return bytes(buf)


def _pg_read_msg(sock: socket.socket) -> tuple[bytes, bytes]:
    hdr = _pg_recv_exact(sock, 5)
    mtype = hdr[:1]
    length = struct.unpack("!I", hdr[1:])[0]
    payload = _pg_recv_exact(sock, length - 4) if length > 4 else b""
    return mtype, payload


def _pg_parse_error(payload: bytes) -> str:
    parts = {}
    i = 0
    while i < len(payload) and payload[i] != 0:
        code = chr(payload[i])
        end = payload.index(0, i + 1)
        parts[code] = payload[i + 1:end].decode("utf-8", "replace")
        i = end + 1
    return parts.get("M") or parts.get("S") or "PostgreSQL error"


def _pg_scram_sha256(sock: socket.socket, user: str, password: str) -> None:
    nonce = base64.b64encode(secrets.token_bytes(18)).decode("ascii")
    client_first_bare = f"n=,r={nonce}"
    client_first = f"n,,{client_first_bare}".encode("utf-8")
    mech = b"SCRAM-SHA-256\x00"
    sock.sendall(_pg_pack(b"p", mech + struct.pack("!I", len(client_first)) + client_first))

    mtype, payload = _pg_read_msg(sock)
    if mtype == b"E":
        raise RuntimeError(_pg_parse_error(payload))
    if mtype != b"R" or struct.unpack("!I", payload[:4])[0] != 11:
        raise RuntimeError("Unexpected SCRAM server-first response.")
    server_first = payload[4:].decode("utf-8")
    kv = dict(item.split("=", 1) for item in server_first.split(",") if "=" in item)
    srv_nonce = kv["r"]
    if not srv_nonce.startswith(nonce):
        raise RuntimeError("SCRAM server nonce mismatch.")
    salt = base64.b64decode(kv["s"])
    iters = int(kv["i"])

    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    client_final_no_proof = f"c=biws,r={srv_nonce}"
    auth_msg = f"{client_first_bare},{server_first},{client_final_no_proof}".encode("utf-8")
    client_sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
    proof = bytes(a ^ b for a, b in zip(client_key, client_sig))
    client_final = f"{client_final_no_proof},p={base64.b64encode(proof).decode('ascii')}".encode("utf-8")
    sock.sendall(_pg_pack(b"p", client_final))

    mtype, payload = _pg_read_msg(sock)
    if mtype == b"E":
        raise RuntimeError(_pg_parse_error(payload))
    if mtype != b"R" or struct.unpack("!I", payload[:4])[0] != 12:
        raise RuntimeError("Unexpected SCRAM server-final response.")


_PG_WRITE_RE = None


def _assert_readonly_sql(sql: str) -> None:
    """Reject multi-statement SQL, comments hiding mutations, and any write/DDL keyword."""
    import re
    global _PG_WRITE_RE
    if _PG_WRITE_RE is None:
        _PG_WRITE_RE = re.compile(
            r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|COPY|CALL|DO|EXECUTE|MERGE|VACUUM|SET|LOCK|COMMENT|SECURITY|REASSIGN|CLUSTER|REFRESH)\b",
            re.I,
        )
    # Strip block comments, line comments, and single-quoted string literals before inspection
    cleaned = re.sub(r"/\*.*?\*/", " ", sql, flags=re.S)
    cleaned = re.sub(r"--[^\n]*", " ", cleaned)
    cleaned = re.sub(r"'(?:''|[^'])*'", "''", cleaned).strip()
    if not cleaned:
        raise ValueError("SQL query is empty.")
    # Reject multiple statements separated by semicolons
    stripped_tail = cleaned.rstrip(";").strip()
    if ";" in stripped_tail:
        raise ValueError("Postgres connector is in read-only mode (multiple SQL statements are not allowed).")
    first = (stripped_tail.split(None, 1)[0] if stripped_tail else "").upper()
    if first not in ("SELECT", "WITH", "SHOW", "EXPLAIN", "VALUES"):
        raise ValueError("Postgres connector is in read-only mode (only SELECT/WITH/SHOW/EXPLAIN allowed).")
    if _PG_WRITE_RE.search(stripped_tail):
        raise ValueError("Postgres connector is in read-only mode (write/DDL keywords are blocked).")


def _pg_query(conn_url: str, sql: str, max_rows: int = 200, read_only: bool = False) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(conn_url.strip())
    if parsed.scheme not in ("postgres", "postgresql"):
        raise ValueError("Postgres connection_url must start with postgres:// or postgresql://")
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 5432
    user = urllib.parse.unquote(parsed.username or "postgres")
    password = urllib.parse.unquote(parsed.password or "")
    dbname = urllib.parse.unquote(parsed.path.lstrip("/") or "postgres")
    qs = urllib.parse.parse_qs(parsed.query)
    sslmode = (qs.get("sslmode") or ["prefer"])[0].lower()

    raw_sock = socket.create_connection((host, port), timeout=15.0)
    sock: socket.socket = raw_sock
    try:
        if sslmode != "disable":
            sock.sendall(struct.pack("!II", 8, 80877103))  # SSLRequest
            ans = _pg_recv_exact(sock, 1)
            if ans == b"S":
                ctx = _ssl_context()
                if sslmode in ("prefer", "require"):
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
            elif sslmode in ("require", "verify-ca", "verify-full"):
                raise RuntimeError("PostgreSQL server does not support SSL/TLS.")

        startup_params = b"".join(
            k.encode() + b"\x00" + v.encode() + b"\x00"
            for k, v in (("user", user), ("database", dbname), ("client_encoding", "UTF8"))
        ) + b"\x00"
        sock.sendall(struct.pack("!II", len(startup_params) + 8, 196608) + startup_params)

        # Auth loop until ReadyForQuery ('Z')
        while True:
            mtype, payload = _pg_read_msg(sock)
            if mtype == b"E":
                raise RuntimeError(_pg_parse_error(payload))
            if mtype == b"R":
                auth_code = struct.unpack("!I", payload[:4])[0]
                if auth_code == 0:
                    continue
                if auth_code == 3:  # cleartext
                    sock.sendall(_pg_pack(b"p", password.encode("utf-8") + b"\x00"))
                elif auth_code == 5:  # md5
                    salt = payload[4:8]
                    inner = hashlib.md5((password + user).encode("utf-8")).hexdigest().encode("ascii")
                    digest = "md5" + hashlib.md5(inner + salt).hexdigest()
                    sock.sendall(_pg_pack(b"p", digest.encode("ascii") + b"\x00"))
                elif auth_code == 10:  # SASL
                    _pg_scram_sha256(sock, user, password)
                else:
                    raise RuntimeError(f"Unsupported PostgreSQL auth method ({auth_code}).")
            elif mtype == b"Z":
                break

        # Enforce engine-level read-only transaction when read_only=True
        if read_only:
            sock.sendall(_pg_pack(b"Q", b"SET TRANSACTION READ ONLY;\x00"))
            while True:
                mt, pl = _pg_read_msg(sock)
                if mt == b"E":
                    raise RuntimeError(_pg_parse_error(pl))
                if mt == b"Z":
                    break
        # Simple Query ('Q')
        sock.sendall(_pg_pack(b"Q", sql.encode("utf-8") + b"\x00"))
        columns: list[str] = []
        rows: list[list[Any]] = []
        tag = ""
        truncated = False
        while True:
            mtype, payload = _pg_read_msg(sock)
            if mtype == b"E":
                raise RuntimeError(_pg_parse_error(payload))
            if mtype == b"T":  # RowDescription
                ncols = struct.unpack("!H", payload[:2])[0]
                pos = 2
                columns = []
                for _ in range(ncols):
                    end = payload.index(0, pos)
                    columns.append(payload[pos:end].decode("utf-8", "replace"))
                    pos = end + 1 + 18
            elif mtype == b"D":  # DataRow
                if len(rows) >= max_rows:
                    truncated = True
                    continue
                ncols = struct.unpack("!H", payload[:2])[0]
                pos = 2
                row: list[Any] = []
                for _ in range(ncols):
                    flen = struct.unpack("!i", payload[pos:pos + 4])[0]
                    pos += 4
                    if flen < 0:
                        row.append(None)
                    else:
                        row.append(payload[pos:pos + flen].decode("utf-8", "replace"))
                        pos += flen
                rows.append(row)
            elif mtype == b"C":
                tag = payload.rstrip(b"\x00").decode("utf-8", "replace")
            elif mtype == b"Z":
                break
        try:
            sock.sendall(_pg_pack(b"X", b""))
        except OSError:
            pass
        return {"columns": columns, "rows": rows, "row_count": len(rows), "truncated": truncated, "tag": tag}
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Per-Connector Action Handlers
# ---------------------------------------------------------------------------
def _run_github(cfg: dict[str, str], action: str, p: dict[str, Any]) -> Any:
    hdrs = {"Authorization": f"Bearer {cfg['token']}", "X-GitHub-Api-Version": "2022-11-28"}
    owner = str(p.get("owner") or cfg.get("default_owner") or "").strip()
    repo = str(p.get("repo") or "").strip()
    if action == "list_repos":
        per = min(int(p.get("limit") or 20), 50)
        url = f"https://api.github.com/users/{urllib.parse.quote(owner)}/repos?sort=updated&per_page={per}" if owner else f"https://api.github.com/user/repos?sort=updated&per_page={per}"
        data = _api_json(url, headers=hdrs)
        return [{"full_name": r.get("full_name"), "private": r.get("private"), "description": r.get("description"), "url": r.get("html_url"), "updated_at": r.get("updated_at")} for r in data]
    if action == "get_repo":
        return _api_json(f"https://api.github.com/repos/{owner}/{repo}", headers=hdrs)
    if action == "list_issues":
        state = urllib.parse.quote(str(p.get("state") or "open"))
        per = min(int(p.get("limit") or 20), 50)
        data = _api_json(f"https://api.github.com/repos/{owner}/{repo}/issues?state={state}&per_page={per}", headers=hdrs)
        return [{"number": i.get("number"), "title": i.get("title"), "state": i.get("state"), "url": i.get("html_url"), "user": (i.get("user") or {}).get("login")} for i in data]
    if action == "get_issue":
        return _api_json(f"https://api.github.com/repos/{owner}/{repo}/issues/{int(p['number'])}", headers=hdrs)
    if action == "create_issue":
        return _api_json(f"https://api.github.com/repos/{owner}/{repo}/issues", method="POST", headers=hdrs, body={"title": p["title"], "body": p.get("body", "")})
    if action == "add_comment":
        return _api_json(f"https://api.github.com/repos/{owner}/{repo}/issues/{int(p['number'])}/comments", method="POST", headers=hdrs, body={"body": p["body"]})
    if action == "list_prs":
        state = urllib.parse.quote(str(p.get("state") or "open"))
        data = _api_json(f"https://api.github.com/repos/{owner}/{repo}/pulls?state={state}&per_page=20", headers=hdrs)
        return [{"number": pr.get("number"), "title": pr.get("title"), "state": pr.get("state"), "url": pr.get("html_url")} for pr in data]
    if action == "search_code":
        q = urllib.parse.quote(str(p["query"]))
        data = _api_json(f"https://api.github.com/search/code?q={q}&per_page=15", headers=hdrs)
        return [{"path": it.get("path"), "repo": (it.get("repository") or {}).get("full_name"), "url": it.get("html_url")} for it in data.get("items") or []]
    if action == "get_file":
        path = urllib.parse.quote(str(p["path"]).lstrip("/"))
        data = _api_json(f"https://api.github.com/repos/{owner}/{repo}/contents/{path}", headers=hdrs)
        if data.get("encoding") == "base64" and data.get("content"):
            content = base64.b64decode(data["content"]).decode("utf-8", "replace")
            return {"path": data.get("path"), "sha": data.get("sha"), "content": content[:16000]}
        return data
    if action == "list_workflows":
        data = _api_json(f"https://api.github.com/repos/{owner}/{repo}/actions/runs?per_page=10", headers=hdrs)
        return [{"id": r.get("id"), "name": r.get("name"), "status": r.get("status"), "conclusion": r.get("conclusion"), "branch": r.get("head_branch"), "url": r.get("html_url")} for r in data.get("workflow_runs") or []]
    raise ValueError(f"Unknown github action: {action}")


def _google_refresh_if_needed(cfg: dict[str, str]) -> str:
    token = cfg.get("access_token", "")
    if cfg.get("refresh_token") and cfg.get("client_id") and cfg.get("client_secret") and not token:
        form = urllib.parse.urlencode({
            "client_id": cfg["client_id"],
            "client_secret": cfg["client_secret"],
            "refresh_token": cfg["refresh_token"],
            "grant_type": "refresh_token",
        }).encode("utf-8")
        req = urllib.request.Request("https://oauth2.googleapis.com/token", data=form, method="POST")
        with urllib.request.urlopen(req, timeout=15.0, context=_ssl_context()) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        token = str(data.get("access_token") or "")
        if token:
            _set_secret("google_workspace", "access_token", token)
    return token


def _run_google_workspace(cfg: dict[str, str], action: str, p: dict[str, Any]) -> Any:
    hdrs = {"Authorization": f"Bearer {_google_refresh_if_needed(cfg)}"}
    if action == "gmail_search":
        q = urllib.parse.quote(str(p.get("query") or ""))
        lim = min(int(p.get("limit") or 10), 25)
        return _api_json(f"https://gmail.googleapis.com/gmail/v1/users/me/messages?q={q}&maxResults={lim}", headers=hdrs)
    if action == "gmail_read":
        mid = urllib.parse.quote(str(p["message_id"]))
        return _api_json(f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{mid}?format=full", headers=hdrs)
    if action == "gmail_draft":
        raw_msg = f"To: {p['to']}\r\nSubject: {p['subject']}\r\n\r\n{p.get('body', '')}"
        b64 = base64.urlsafe_b64encode(raw_msg.encode("utf-8")).decode("ascii")
        return _api_json("https://gmail.googleapis.com/gmail/v1/users/me/drafts", method="POST", headers=hdrs, body={"message": {"raw": b64}})
    if action in ("drive_search", "drive_list"):
        q = str(p.get("query") or "trashed=false")
        lim = min(int(p.get("limit") or 15), 50)
        qs = urllib.parse.urlencode({"q": q, "pageSize": lim, "fields": "files(id,name,mimeType,modifiedTime,webViewLink)"})
        return _api_json(f"https://www.googleapis.com/drive/v3/files?{qs}", headers=hdrs)
    if action == "docs_read":
        did = urllib.parse.quote(str(p["document_id"]))
        return _api_json(f"https://docs.googleapis.com/v1/documents/{did}", headers=hdrs)
    if action == "calendar_list":
        cal = urllib.parse.quote(str(p.get("calendar_id") or "primary"))
        qs = urllib.parse.urlencode({"maxResults": min(int(p.get("limit") or 15), 50), "singleEvents": "true", "orderBy": "startTime",
                                     **({"timeMin": str(p["time_min"])} if p.get("time_min") else {})})
        return _api_json(f"https://www.googleapis.com/calendar/v3/calendars/{cal}/events?{qs}", headers=hdrs)
    if action == "calendar_create":
        cal = urllib.parse.quote(str(p.get("calendar_id") or "primary"))
        body = {"summary": p["summary"], "start": {"dateTime": p["start"]}, "end": {"dateTime": p["end"]}}
        if p.get("description"):
            body["description"] = p["description"]
        return _api_json(f"https://www.googleapis.com/calendar/v3/calendars/{cal}/events", method="POST", headers=hdrs, body=body)
    raise ValueError(f"Unknown google_workspace action: {action}")


def _run_notion(cfg: dict[str, str], action: str, p: dict[str, Any]) -> Any:
    hdrs = {"Authorization": f"Bearer {cfg['token']}", "Notion-Version": "2022-06-28"}
    if action == "search":
        return _api_json("https://api.notion.com/v1/search", method="POST", headers=hdrs, body={"query": p.get("query", ""), "page_size": min(int(p.get("limit") or 10), 25)})
    if action == "get_page":
        return _api_json(f"https://api.notion.com/v1/pages/{urllib.parse.quote(str(p['page_id']))}", headers=hdrs)
    if action == "get_blocks":
        return _api_json(f"https://api.notion.com/v1/blocks/{urllib.parse.quote(str(p['page_id']))}/children?page_size=50", headers=hdrs)
    if action == "query_database":
        body = {k: v for k, v in p.items() if k in ("filter", "sorts", "page_size")}
        return _api_json(f"https://api.notion.com/v1/databases/{urllib.parse.quote(str(p['database_id']))}/query", method="POST", headers=hdrs, body=body)
    if action == "create_page":
        return _api_json("https://api.notion.com/v1/pages", method="POST", headers=hdrs, body=p)
    raise ValueError(f"Unknown notion action: {action}")


def _run_slack(cfg: dict[str, str], action: str, p: dict[str, Any]) -> Any:
    hdrs = {"Authorization": f"Bearer {cfg['token']}"}
    if action == "list_channels":
        lim = min(int(p.get("limit") or 30), 100)
        return _api_json(f"https://slack.com/api/conversations.list?limit={lim}&types=public_channel,private_channel", headers=hdrs)
    if action == "channel_history":
        ch = urllib.parse.quote(str(p["channel"]))
        lim = min(int(p.get("limit") or 20), 50)
        return _api_json(f"https://slack.com/api/conversations.history?channel={ch}&limit={lim}", headers=hdrs)
    if action == "search_messages":
        q = urllib.parse.quote(str(p["query"]))
        return _api_json(f"https://slack.com/api/search.messages?query={q}&count=15", headers=hdrs)
    if action == "post_message":
        return _api_json("https://slack.com/api/chat.postMessage", method="POST", headers=hdrs, body={"channel": p["channel"], "text": p["text"]})
    raise ValueError(f"Unknown slack action: {action}")


def _run_linear(cfg: dict[str, str], action: str, p: dict[str, Any]) -> Any:
    hdrs = {"Authorization": cfg["api_key"]}
    def gql(query: str, variables: dict[str, Any] | None = None) -> Any:
        return _api_json("https://api.linear.app/graphql", method="POST", headers=hdrs, body={"query": query, "variables": variables or {}})
    if action == "list_teams":
        return gql("{ teams { nodes { id name key } } }")
    if action == "list_issues":
        lim = min(int(p.get("limit") or 20), 50)
        return gql("query($n:Int!){ issues(first:$n){ nodes { id identifier title state{name} priority url } } }", {"n": lim})
    if action == "search_issues":
        return gql("query($q:String!){ issueSearch(query:$q, first:15){ nodes { id identifier title state{name} url } } }", {"q": str(p["query"])})
    if action == "create_issue":
        return gql("mutation($t:String!,$d:String,$tid:String!){ issueCreate(input:{title:$t,description:$d,teamId:$tid}){ success issue{ id identifier url } } }",
                   {"t": p["title"], "d": p.get("description", ""), "tid": p["team_id"]})
    raise ValueError(f"Unknown linear action: {action}")


def _run_jira(cfg: dict[str, str], action: str, p: dict[str, Any]) -> Any:
    base = cfg["site_url"].rstrip("/")
    cred = base64.b64encode(f"{cfg['email']}:{cfg['api_token']}".encode("utf-8")).decode("ascii")
    hdrs = {"Authorization": f"Basic {cred}"}
    if action == "search_issues":
        jql = urllib.parse.quote(str(p.get("jql") or "ORDER BY updated DESC"))
        lim = min(int(p.get("limit") or 15), 50)
        return _api_json(f"{base}/rest/api/3/search/jql?jql={jql}&maxResults={lim}", headers=hdrs)
    if action == "get_issue":
        return _api_json(f"{base}/rest/api/3/issue/{urllib.parse.quote(str(p['issue_key']))}", headers=hdrs)
    if action == "create_issue":
        body = {"fields": {"project": {"key": p["project_key"]}, "summary": p["summary"], "issuetype": {"name": p.get("issue_type", "Task")}}}
        return _api_json(f"{base}/rest/api/3/issue", method="POST", headers=hdrs, body=body)
    if action == "add_comment":
        adf = {"body": {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": str(p["body"])}]}]}}
        return _api_json(f"{base}/rest/api/3/issue/{urllib.parse.quote(str(p['issue_key']))}/comment", method="POST", headers=hdrs, body=adf)
    raise ValueError(f"Unknown jira action: {action}")


def _run_vercel(cfg: dict[str, str], action: str, p: dict[str, Any]) -> Any:
    hdrs = {"Authorization": f"Bearer {cfg['token']}"}
    team_q = f"&teamId={urllib.parse.quote(cfg['team_id'])}" if cfg.get("team_id") else ""
    if action == "list_projects":
        return _api_json(f"https://api.vercel.com/v9/projects?limit=20{team_q}", headers=hdrs)
    if action == "list_deployments":
        proj_q = f"&projectId={urllib.parse.quote(str(p['project_id']))}" if p.get("project_id") else ""
        return _api_json(f"https://api.vercel.com/v6/deployments?limit=15{proj_q}{team_q}", headers=hdrs)
    if action == "get_deployment":
        did = urllib.parse.quote(str(p["deployment_id"]))
        return _api_json(f"https://api.vercel.com/v13/deployments/{did}?{team_q.lstrip('&')}", headers=hdrs)
    if action == "deployment_events":
        did = urllib.parse.quote(str(p["deployment_id"]))
        return _api_json(f"https://api.vercel.com/v3/deployments/{did}/events?{team_q.lstrip('&')}", headers=hdrs)
    raise ValueError(f"Unknown vercel action: {action}")


def _run_supabase(cfg: dict[str, str], action: str, p: dict[str, Any]) -> Any:
    base = cfg["project_url"].rstrip("/")
    hdrs = {"apikey": cfg["api_key"], "Authorization": f"Bearer {cfg['api_key']}"}
    if action == "query_table":
        table = urllib.parse.quote(str(p["table"]))
        select = urllib.parse.quote(str(p.get("select") or "*"))
        lim = min(int(p.get("limit") or 50), 200)
        extra = f"&{p['filter']}" if p.get("filter") else ""
        return _api_json(f"{base}/rest/v1/{table}?select={select}&limit={lim}{extra}", headers=hdrs)
    if action == "insert_row":
        table = urllib.parse.quote(str(p["table"]))
        return _api_json(f"{base}/rest/v1/{table}", method="POST", headers={**hdrs, "Prefer": "return=representation"}, body=p["row"])
    if action == "rpc":
        fn = urllib.parse.quote(str(p["function"]))
        return _api_json(f"{base}/rest/v1/rpc/{fn}", method="POST", headers=hdrs, body=p.get("args") or {})
    if action == "list_buckets":
        return _api_json(f"{base}/storage/v1/bucket", headers=hdrs)
    raise ValueError(f"Unknown supabase action: {action}")


def _run_postgres(cfg: dict[str, str], action: str, p: dict[str, Any]) -> Any:
    url = cfg["connection_url"]
    read_only = str(cfg.get("read_only") or "true").lower() not in ("false", "0", "no")
    if action == "list_tables":
        return _pg_query(url, "SELECT table_schema, table_name FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY 1,2 LIMIT 200;")
    if action == "describe_table":
        tbl = str(p["table"]).replace("'", "''")
        return _pg_query(url, f"SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_name = '{tbl}' ORDER BY ordinal_position;")
    if action == "query":
        sql = str(p["sql"]).strip()
        if read_only:
            _assert_readonly_sql(sql)
        return _pg_query(url, sql, max_rows=min(int(p.get("limit") or 200), 500), read_only=read_only)
    raise ValueError(f"Unknown postgres action: {action}")


def _run_shopify(cfg: dict[str, str], action: str, p: dict[str, Any]) -> Any:
    domain = cfg["shop_domain"].strip().removeprefix("https://").removeprefix("http://").rstrip("/")
    base = f"https://{domain}/admin/api/{SHOPIFY_API_VERSION}"
    hdrs = {"X-Shopify-Access-Token": cfg["access_token"]}
    if action == "shop_info":
        return _api_json(f"{base}/shop.json", headers=hdrs)
    if action == "list_products":
        lim = min(int(p.get("limit") or 20), 50)
        return _api_json(f"{base}/products.json?limit={lim}", headers=hdrs)
    if action == "search_products":
        title = urllib.parse.quote(str(p.get("title") or p.get("query") or ""))
        return _api_json(f"{base}/products.json?title={title}&limit=20", headers=hdrs)
    if action == "list_orders":
        status = urllib.parse.quote(str(p.get("status") or "any"))
        lim = min(int(p.get("limit") or 20), 50)
        return _api_json(f"{base}/orders.json?status={status}&limit={lim}", headers=hdrs)
    if action == "list_customers":
        lim = min(int(p.get("limit") or 20), 50)
        return _api_json(f"{base}/customers.json?limit={lim}", headers=hdrs)
    if action == "inventory_levels":
        ids = urllib.parse.quote(str(p.get("inventory_item_ids") or ""))
        if not ids:
            return _api_json(f"{base}/locations.json", headers=hdrs)
        return _api_json(f"{base}/inventory_levels.json?inventory_item_ids={ids}", headers=hdrs)
    raise ValueError(f"Unknown shopify action: {action}")


_HANDLERS = {
    "github": _run_github,
    "google_workspace": _run_google_workspace,
    "notion": _run_notion,
    "slack": _run_slack,
    "linear": _run_linear,
    "jira": _run_jira,
    "vercel": _run_vercel,
    "supabase": _run_supabase,
    "postgres": _run_postgres,
    "shopify": _run_shopify,
}


def test_connector(cid: str) -> dict[str, Any]:
    """Run a live read-only check against the connector and store the result."""
    if cid not in CONNECTOR_SPECS:
        raise ValueError(f"Unknown connector: {cid}")
    cfg, configured = _resolved_config(cid)
    if not configured:
        return {"ok": False, "detail": "Missing required credentials."}
    try:
        if cid == "github":
            me = _api_json("https://api.github.com/user", headers={"Authorization": f"Bearer {cfg['token']}"})
            detail = f"Connected as @{me.get('login', 'github-user')}"
        elif cid == "google_workspace":
            me = _api_json("https://www.googleapis.com/oauth2/v2/userinfo", headers={"Authorization": f"Bearer {_google_refresh_if_needed(cfg)}"})
            detail = f"Connected as {me.get('email', 'Google account')}"
        elif cid == "notion":
            me = _api_json("https://api.notion.com/v1/users/me", headers={"Authorization": f"Bearer {cfg['token']}", "Notion-Version": "2022-06-28"})
            detail = f"Connected ({me.get('name') or 'Notion integration'})"
        elif cid == "slack":
            res = _api_json("https://slack.com/api/auth.test", headers={"Authorization": f"Bearer {cfg['token']}"})
            if not res.get("ok"):
                raise RuntimeError(res.get("error") or "Slack auth.test failed")
            detail = f"Connected to {res.get('team', 'Slack')} as {res.get('user', 'bot')}"
        elif cid == "linear":
            res = _run_linear(cfg, "list_teams", {})
            teams = (((res.get("data") or {}).get("teams") or {}).get("nodes") or [])
            detail = f"Connected ({len(teams)} team{'s' if len(teams) != 1 else ''})"
        elif cid == "jira":
            base = cfg["site_url"].rstrip("/")
            cred = base64.b64encode(f"{cfg['email']}:{cfg['api_token']}".encode("utf-8")).decode("ascii")
            me = _api_json(f"{base}/rest/api/3/myself", headers={"Authorization": f"Basic {cred}"})
            detail = f"Connected as {me.get('displayName') or cfg['email']}"
        elif cid == "vercel":
            me = _api_json("https://api.vercel.com/v2/user", headers={"Authorization": f"Bearer {cfg['token']}"})
            detail = f"Connected as {(me.get('user') or {}).get('username', 'Vercel user')}"
        elif cid == "supabase":
            res = _run_supabase(cfg, "list_buckets", {})
            count = len(res) if isinstance(res, list) else 0
            detail = f"Connected ({count} storage bucket{'s' if count != 1 else ''})"
        elif cid == "postgres":
            res = _pg_query(cfg["connection_url"], "SELECT 1 AS ok;")
            detail = f"Connected (SELECT 1 -> {res['rows'][0][0] if res['rows'] else 'ok'})"
        elif cid == "shopify":
            res = _run_shopify(cfg, "shop_info", {})
            shop = res.get("shop") or {}
            detail = f"Connected to {shop.get('name') or cfg['shop_domain']}"
        else:
            detail = "Connected"
        result = {"ok": True, "detail": detail, "tested_at": int(time.time())}
    except Exception as exc:
        result = {"ok": False, "detail": f"{exc.__class__.__name__}: {exc}"[:300], "tested_at": int(time.time())}

    with _LOCK:
        state = _read_state()
        entry = state.get(cid) if isinstance(state.get(cid), dict) else {}
        entry["last_test"] = result
        state[cid] = entry
        _write_state(state)
    return result


def call_connector(name: str, action: str, params: dict[str, Any] | None = None) -> str:
    """Execute a connector action on behalf of the model and return a clean string result."""
    cid = str(name or "").strip().lower()
    act = str(action or "").strip()
    if cid not in CONNECTOR_SPECS:
        return f"connector: unknown connector '{cid}'. Available: {', '.join(CONNECTOR_SPECS)}"
    state = _read_state().get(cid) or {}
    cfg, configured = _resolved_config(cid)
    if not configured:
        return f"connector: '{cid}' is not configured yet. Ask the user to add credentials in Settings -> Connectors."
    if not state.get("enabled", False):
        return f"connector: '{cid}' is currently disabled. Ask the user to enable it in Settings -> Connectors."
    if act not in CONNECTOR_SPECS[cid]["actions"]:
        return f"connector: unknown action '{act}' for {cid}. Valid actions: {', '.join(CONNECTOR_SPECS[cid]['actions'])}"
    try:
        out = _HANDLERS[cid](cfg, act, params if isinstance(params, dict) else {})
        return _clip_json(out)
    except Exception as exc:
        return f"connector {cid}.{act} failed ({exc.__class__.__name__}: {exc})"
