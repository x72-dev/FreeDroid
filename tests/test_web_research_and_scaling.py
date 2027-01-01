"""Tests for stdlib web research tools (web_search, web_fetch) and unlimited-chat scaling fixes."""
from __future__ import annotations

import json
import os
import time
from types import SimpleNamespace
from unittest import mock

from freedroid import session
from freedroid.runtime import agent, web_research
from freedroid.server import Hub


def test_ssrf_guard_blocks_local_and_private_targets():
    blocked = [
        "http://127.0.0.1:8080/api/state",
        "http://localhost/secret",
        "http://10.0.0.1/admin",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:1455/auth/callback",
        "file:///etc/passwd",
        "ftp://example.com/file",
    ]
    for url in blocked:
        _, err = web_research.validate_public_url(url)
        assert err is not None, f"Expected {url} to be blocked"


def test_ddg_html_parser_unwraps_redirect_urls():
    sample = """
    <div class="result">
      <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.python.org%2F3%2F&amp;rut=abc">Python 3 Documentation</a>
      <a class="result__snippet">Official Python 3 reference and tutorials.</a>
    </div>
    """
    rows = web_research._parse_ddg_html(sample, 5)
    assert len(rows) == 1
    assert rows[0]["title"] == "Python 3 Documentation"
    assert rows[0]["url"] == "https://docs.python.org/3/"
    assert "Official Python 3" in rows[0]["snippet"]


def test_web_fetch_strips_scripts_and_formats_json():
    html_bytes = b"<html><head><title>Demo Page</title><style>body{color:red}</style></head><body><h1>Hello</h1><script>alert(1)</script><p>Clean text here.</p></body></html>"
    with mock.patch.object(web_research, "_http_request", return_value=("https://example.com", 200, "text/html; charset=utf-8", html_bytes)):
        out = web_research.web_fetch("https://example.com")
    assert "Title: Demo Page" in out
    assert "Clean text here." in out
    assert "alert(1)" not in out
    assert "color:red" not in out

    json_bytes = b'{"ok":true,"count":42}'
    with mock.patch.object(web_research, "_http_request", return_value=("https://api.example.com/v1", 200, "application/json", json_bytes)):
        jout = web_research.web_fetch("https://api.example.com/v1")
    assert '"count": 42' in jout


def test_agent_exposes_web_research_tools():
    names = [t["name"] for t in agent.TOOLS]
    assert "bash" in names
    assert "web_search" in names
    assert "web_fetch" in names
    assert agent.invalid_arguments("web_search", {}) is not None
    assert agent.invalid_arguments("web_search", {"query": "python 3.13 release"}) is None
    assert agent.invalid_arguments("web_fetch", {}) is not None
    assert agent.invalid_arguments("web_fetch", {"url": "https://example.com"}) is None


def test_session_info_cache_avoids_rereading_transcript(tmp_path, monkeypatch):
    monkeypatch.setenv("FREEDROID_HOME", str(tmp_path))
    sdir = tmp_path / "sessions" / "s1"
    sdir.mkdir(parents=True)
    (sdir / "session.json").write_text(json.dumps({"id": "s1", "interactive": True}), encoding="utf-8")
    (sdir / "messages.json").write_text(json.dumps([{"time": 100.0}]), encoding="utf-8")
    (sdir / "transcript.json").write_text(
        json.dumps({"items": [{"role": "user", "content": "Hello unlimited chats"}]}),
        encoding="utf-8",
    )

    with mock.patch.object(session, "first_user_text", wraps=session.first_user_text) as spy:
        first = session.info(sdir)
        second = session.info(sdir)
        assert first["title"] == "Hello unlimited chats"
        assert second["title"] == "Hello unlimited chats"
        assert spy.call_count == 1  # second call served from stat-keyed cache

        # Touch transcript.json with newer mtime -> cache invalidates cleanly
        (sdir / "transcript.json").write_text(
            json.dumps({"items": [{"role": "user", "content": "Updated title"}]}),
            encoding="utf-8",
        )
        st = (sdir / "transcript.json").stat()
        os.utime(sdir / "transcript.json", ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
        third = session.info(sdir)
        assert third["title"] == "Updated title"
        assert spy.call_count == 2


def test_hub_evicts_only_idle_controllers(tmp_path):
    hub = Hub.__new__(Hub)
    hub.controllers = {}
    now = time.monotonic()
    for i in range(10):
        hub.controllers[f"idle_{i}"] = SimpleNamespace(busy=False, listeners=[], elsewhere=False, _last_used=now + i)
    hub.controllers["busy_1"] = SimpleNamespace(busy=True, listeners=[], elsewhere=False, _last_used=now - 100)
    hub.controllers["open_1"] = SimpleNamespace(busy=False, listeners=[object()], elsewhere=False, _last_used=now - 200)

    hub._evict_idle_controllers(max_idle=8)
    assert "busy_1" in hub.controllers
    assert "open_1" in hub.controllers
    # Oldest idle controllers evicted, newest kept
    assert "idle_0" not in hub.controllers
    assert "idle_9" in hub.controllers
