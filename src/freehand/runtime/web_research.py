"""Stdlib-only internet research tools (`web_search` and `web_fetch`) for FreeDroid's model.

Runs in-process using Python's standard library (+ certifi on Android) with strict SSRF
protection so the model can research across the public web without touching localhost,
private LAN addresses, or local device files.
"""
from __future__ import annotations

import gzip
import html
import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib
from html.parser import HTMLParser
from typing import Any

USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
)
MAX_RAW_BYTES = 2 * 1024 * 1024  # 2 MB cap per page to protect mobile RAM
MAX_REDIRECTS = 5
DEFAULT_TIMEOUT_S = 15.0
DEFAULT_FETCH_CHARS = 18000
MAX_FETCH_CHARS = 40000


def _ssl_context() -> ssl.SSLContext:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _is_blocked_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_url(url: str) -> tuple[str, str | None]:
    """Validate *url* is public http(s) and does not resolve to loopback/private/link-local IPs.

    Returns `(normalized_url, error_message_or_None)`.
    """
    raw = str(url or "").strip()
    if not raw:
        return "", "URL is empty."
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return "", f"Unsupported URL scheme '{parsed.scheme}'; only http and https are allowed."
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return "", "URL is missing a hostname."
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        return "", f"Blocked local/private host: {host}"
    try:
        ipaddress.ip_address(host)
        if _is_blocked_ip(host):
            return "", f"Blocked non-public IP address: {host}"
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except OSError as exc:
            return "", f"Could not resolve host '{host}': {exc}"
        if not infos:
            return "", f"Could not resolve host '{host}'."
        for info in infos:
            ip_str = info[4][0]
            if _is_blocked_ip(ip_str):
                return "", f"Blocked non-public IP ({ip_str}) resolved for host '{host}'."
    return raw, None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_request(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    max_bytes: int = MAX_RAW_BYTES,
) -> tuple[str, int, str, bytes]:
    """Perform a redirect-safe, SSRF-checked HTTP request. Returns (final_url, status, content_type, body)."""
    current_url = url
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_ssl_context()))

    for _ in range(MAX_REDIRECTS + 1):
        checked_url, err = validate_public_url(current_url)
        if err:
            raise ValueError(err)
        req_headers = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            **(headers or {}),
        }
        req = urllib.request.Request(checked_url, data=data, headers=req_headers, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                ctype = resp.headers.get("Content-Type") or ""
                enc = (resp.headers.get("Content-Encoding") or "").lower().strip()
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raw = raw[:max_bytes]
                if enc == "gzip":
                    try:
                        raw = gzip.decompress(raw)
                    except OSError:
                        pass
                elif enc == "deflate":
                    try:
                        raw = zlib.decompress(raw)
                    except zlib.error:
                        try:
                            raw = zlib.decompress(raw, -zlib.MAX_WBITS)
                        except zlib.error:
                            pass
                return checked_url, status, ctype, raw
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                loc = exc.headers.get("Location")
                if not loc:
                    raise
                current_url = urllib.parse.urljoin(checked_url, loc)
                if exc.code == 303:
                    method, data = "GET", None
                continue
            raise
    raise ValueError(f"Too many redirects (>{MAX_REDIRECTS}).")


class _ReadableHTMLParser(HTMLParser):
    """Extract clean readable text and title from HTML using Python stdlib only."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "template", "iframe", "canvas", "head"})
    _BLOCK_TAGS = frozenset({
        "p", "div", "section", "article", "main", "header", "footer", "aside", "nav",
        "h1", "h2", "h3", "h4", "h5", "h6", "li", "tr", "br", "hr", "pre", "blockquote",
    })

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self.title_parts: list[str] = []
        self.chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = True
            return
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if t in ("h1", "h2", "h3"):
            self.chunks.append("\n\n## ")
        elif t == "li":
            self.chunks.append("\n- ")
        elif t in self._BLOCK_TAGS:
            self.chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
            return
        if t in self._SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth:
            return
        if t in self._BLOCK_TAGS:
            self.chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._skip_depth:
            return
        if data:
            self.chunks.append(data)

    def result(self) -> tuple[str, str]:
        title = " ".join("".join(self.title_parts).split()).strip()
        raw = "".join(self.chunks)
        lines = [" ".join(line.split()) for line in raw.splitlines()]
        out: list[str] = []
        blank = False
        for line in lines:
            if not line:
                if not blank and out:
                    out.append("")
                blank = True
            else:
                out.append(line)
                blank = False
        return title, "\n".join(out).strip()


def _decode_bytes(raw: bytes, content_type: str) -> str:
    m = re.search(r"charset=([^\s;\"']+)", content_type or "", re.I)
    enc = m.group(1).strip() if m else "utf-8"
    try:
        return raw.decode(enc, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def _unwrap_ddg_url(href: str) -> str:
    raw = html.unescape(str(href or "").strip())
    if raw.startswith("//"):
        raw = "https:" + raw
    parsed = urllib.parse.urlsplit(raw)
    if "duckduckgo.com" in (parsed.hostname or "") and parsed.path.startswith("/l/"):
        qs = urllib.parse.parse_qs(parsed.query)
        if qs.get("uddg"):
            return qs["uddg"][0]
    return raw


def _parse_ddg_html(page: str, max_results: int) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    # Match result links from html.duckduckgo.com/html/
    link_re = re.compile(
        r'<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
        re.I | re.S,
    )
    snip_re = re.compile(
        r'<(?:a|div|span)[^>]+class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</(?:a|div|span)>',
        re.I | re.S,
    )
    tag_re = re.compile(r"<[^>]+>")
    links = list(link_re.finditer(page))
    snips = list(snip_re.finditer(page))
    for i, m in enumerate(links):
        url = _unwrap_ddg_url(m.group(1))
        if not url.startswith(("http://", "https://")):
            continue
        title = " ".join(html.unescape(tag_re.sub("", m.group(2))).split())
        snippet = ""
        if i < len(snips):
            snippet = " ".join(html.unescape(tag_re.sub("", snips[i].group(1))).split())
        if title:
            results.append({"title": title, "url": url, "snippet": snippet})
        if len(results) >= max_results:
            break
    return results


def _parse_ddg_lite(page: str, max_results: int) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    link_re = re.compile(
        r'<a[^>]+class=[\'"]result-link[\'"][^>]+href=[\'"]([^\'"]+)[\'"][^>]*>(.*?)</a>',
        re.I | re.S,
    )
    snip_re = re.compile(
        r'<td[^>]+class=[\'"]result-snippet[\'"][^>]*>(.*?)</td>',
        re.I | re.S,
    )
    tag_re = re.compile(r"<[^>]+>")
    links = list(link_re.finditer(page))
    snips = list(snip_re.finditer(page))
    for i, m in enumerate(links):
        url = _unwrap_ddg_url(m.group(1))
        if not url.startswith(("http://", "https://")):
            continue
        title = " ".join(html.unescape(tag_re.sub("", m.group(2))).split())
        snippet = ""
        if i < len(snips):
            snippet = " ".join(html.unescape(tag_re.sub("", snips[i].group(1))).split())
        if title:
            results.append({"title": title, "url": url, "snippet": snippet})
        if len(results) >= max_results:
            break
    return results


def _wikipedia_fallback(query: str, max_results: int) -> list[dict[str, str]]:
    qs = urllib.parse.urlencode({
        "action": "opensearch",
        "search": query,
        "limit": str(min(max_results, 8)),
        "namespace": "0",
        "format": "json",
    })
    _, _, ctype, raw = _http_request(f"https://en.wikipedia.org/w/api.php?{qs}", timeout=10.0)
    data = json.loads(_decode_bytes(raw, ctype))
    if not isinstance(data, list) or len(data) < 4:
        return []
    titles, descs, urls = data[1], data[2], data[3]
    out: list[dict[str, str]] = []
    for t, d, u in zip(titles, descs, urls):
        out.append({"title": str(t), "url": str(u), "snippet": str(d)})
    return out


def web_search(query: str, max_results: int = 8) -> str:
    """Search the public internet and return formatted results (title, URL, snippet)."""
    q = " ".join(str(query or "").split()).strip()
    if not q:
        return "web_search: query is empty."
    limit = max(1, min(int(max_results or 8), 15))
    errors: list[str] = []
    results: list[dict[str, str]] = []

    # 1. DuckDuckGo HTML endpoint
    try:
        form = urllib.parse.urlencode({"q": q}).encode("utf-8")
        _, _, ctype, raw = _http_request(
            "https://html.duckduckgo.com/html/",
            method="POST",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Referer": "https://html.duckduckgo.com/"},
            timeout=12.0,
        )
        results = _parse_ddg_html(_decode_bytes(raw, ctype), limit)
    except Exception as exc:
        errors.append(f"ddg-html: {exc.__class__.__name__}: {exc}")

    # 2. DuckDuckGo Lite fallback
    if not results:
        try:
            form = urllib.parse.urlencode({"q": q}).encode("utf-8")
            _, _, ctype, raw = _http_request(
                "https://lite.duckduckgo.com/lite/",
                method="POST",
                data=form,
                headers={"Content-Type": "application/x-www-form-urlencoded", "Referer": "https://lite.duckduckgo.com/"},
                timeout=12.0,
            )
            results = _parse_ddg_lite(_decode_bytes(raw, ctype), limit)
        except Exception as exc:
            errors.append(f"ddg-lite: {exc.__class__.__name__}: {exc}")

    # 3. Wikipedia OpenSearch fallback
    if not results:
        try:
            results = _wikipedia_fallback(q, limit)
        except Exception as exc:
            errors.append(f"wikipedia: {exc.__class__.__name__}: {exc}")

    if not results:
        err_note = f" ({'; '.join(errors)})" if errors else ""
        return f"No web results found for: {q}{err_note}"

    lines = [f"Web search results for: {q}", ""]
    for idx, item in enumerate(results, 1):
        lines.append(f"{idx}. {item['title']}")
        lines.append(f"   URL: {item['url']}")
        if item.get("snippet"):
            lines.append(f"   {item['snippet']}")
    lines.append("")
    lines.append("Tip: Call web_fetch on any URL above to read the full page content.")
    return "\n".join(lines)


def web_fetch(url: str, max_chars: int = DEFAULT_FETCH_CHARS) -> str:
    """Fetch a public web page or JSON/text resource and return clean readable text."""
    cap = max(500, min(int(max_chars or DEFAULT_FETCH_CHARS), MAX_FETCH_CHARS))
    try:
        final_url, status, ctype, raw = _http_request(url, timeout=DEFAULT_TIMEOUT_S)
    except urllib.error.HTTPError as exc:
        return f"web_fetch: HTTP {exc.code} for {url}"
    except Exception as exc:
        return f"web_fetch: failed to fetch {url} ({exc.__class__.__name__}: {exc})"

    lower_ct = ctype.lower()
    if any(b in lower_ct for b in ("image/", "audio/", "video/", "application/pdf", "application/octet-stream", "application/zip")):
        return f"web_fetch: binary content ({ctype or 'unknown'}, {len(raw)} bytes) at {final_url}; cannot extract text."

    text = _decode_bytes(raw, ctype)
    title = ""
    if "json" in lower_ct or text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
            body = json.dumps(parsed, indent=2, ensure_ascii=False)
        except ValueError:
            body = text.strip()
    elif "html" in lower_ct or "<html" in text[:1000].lower() or "<body" in text[:2000].lower():
        parser = _ReadableHTMLParser()
        parser.feed(text)
        parser.close()
        title, body = parser.result()
    else:
        body = text.strip()

    total_len = len(body)
    truncated = total_len > cap
    if truncated:
        body = body[:cap].rstrip() + f"\n\n[truncated: showed {cap:,} of {total_len:,} characters]"

    header = [f"URL: {final_url}", f"HTTP: {status}"]
    if title:
        header.append(f"Title: {title}")
    header.append("")
    return "\n".join(header) + (body or "(empty page)")
