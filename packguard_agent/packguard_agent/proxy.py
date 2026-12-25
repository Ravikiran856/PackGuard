"""Local PEP 503 PyPI proxy bound to 127.0.0.1 only.

Closes the `--index-url` / `python -m pip` bypass by ensuring every package
file download is gated on an exact `name==version + sha256` ALLOW decision
and an active PackGuard phone session.
"""

from __future__ import annotations

import argparse
import base64
from html.parser import HTMLParser
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import logging
import os
import posixpath
import re
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote, urljoin

from packaging.utils import canonicalize_name, parse_sdist_filename, parse_wheel_filename
import requests

from packguard_agent import config as agent_config
from packguard_agent.approval import wait_for_phone_approval
from packguard_agent.client import APIError, PackGuardClient, SessionRequiredError, UnauthorizedError
from packguard_agent.decision_cache import get_cached_decision, put_cached_decision, save_batch_decisions
from packguard_agent.session import ensure_active_session

logger = logging.getLogger(__name__)


def _extract_name_version_from_filename(filename: str, fallback_pkg: str) -> Tuple[str, str]:
    clean_pkg = canonicalize_name(fallback_pkg)
    try:
        if filename.endswith(".whl"):
            name, ver, _, _ = parse_wheel_filename(filename)
            return canonicalize_name(name), str(ver)
        name, ver = parse_sdist_filename(filename)
        return canonicalize_name(name), str(ver)
    except Exception:
        # Fallback regex for synthetic test filenames like foo-1.0.0.tar.gz / foo-1.0.whl
        stem = re.sub(r"\.(whl|tar\.gz|zip|tar\.bz2|tgz)$", "", filename, flags=re.IGNORECASE)
        m = re.match(r"^([A-Za-z0-9._-]+?)-([0-9][^-]*)", stem)
        if m:
            return canonicalize_name(m.group(1)), m.group(2)
        return clean_pkg, "0.0.0"


class _SimpleHTMLParser(HTMLParser):
    """Minimal PEP 503 HTML link extractor."""

    def __init__(self) -> None:
        super().__init__()
        self.links: List[Dict[str, Any]] = []
        self._current_attrs: Optional[Dict[str, Optional[str]]] = None
        self._text_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() == "a":
            self._current_attrs = dict(attrs)
            self._text_parts = []

    def handle_data(self, data: str) -> None:
        if self._current_attrs is not None:
            self._text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_attrs is not None:
            href = self._current_attrs.get("href") or ""
            text = "".join(self._text_parts).strip()
            self.links.append(
                {
                    "href": href,
                    "text": text,
                    "requires-python": self._current_attrs.get("data-requires-python"),
                    "yanked": self._current_attrs.get("data-yanked"),
                }
            )
            self._current_attrs = None
            self._text_parts = []


class PackGuardProxyServer(ThreadingHTTPServer):
    """PEP 503 HTTP proxy strictly bound to 127.0.0.1."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        *,
        local_token: str,
        api_url: Optional[str] = None,
        upstream_simple_url: Optional[str] = None,
        require_session: Optional[bool] = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        if server_address[0] != "127.0.0.1":
            raise ValueError("PackGuard proxy must bind exclusively to 127.0.0.1")

        self.local_token = local_token
        self.api_url = (api_url or agent_config.get_api_url()).rstrip("/")
        self.upstream_simple_url = (upstream_simple_url or agent_config.get_upstream_simple_url()).rstrip("/")
        self.require_session = require_session
        self.timeout_seconds = timeout_seconds
        self.http = requests.Session()
        self._lock = threading.Lock()
        # (name, version, sha256, filename) -> upstream download URL
        self.package_urls: Dict[Tuple[str, str, str, str], str] = {}
        # Cache parsed simple file lists briefly per package so /packages/ direct fetches work
        self._index_cache: Dict[str, List[Dict[str, Any]]] = {}

        super().__init__(server_address, _ProxyRequestHandler)

    def build_client(self) -> PackGuardClient:
        return PackGuardClient(base_url=self.api_url)

    def register_package_files(self, clean_pkg: str, entries: List[Dict[str, Any]]) -> None:
        with self._lock:
            self._index_cache[clean_pkg] = entries
            for e in entries:
                key = (e["name"], e["version"], e["sha256"], e["filename"])
                self.package_urls[key] = e["upstream_url"]

    def resolve_upstream_url(self, clean_pkg: str, version: str, sha256: str, filename: str) -> Optional[str]:
        with self._lock:
            url = self.package_urls.get((clean_pkg, version, sha256, filename))
            if url:
                return url
        # Fallback: fetch upstream index on demand
        entries = self.fetch_upstream_simple(clean_pkg)
        if entries:
            for e in entries:
                if e["sha256"] == sha256 and e["filename"] == filename:
                    return e["upstream_url"]
        return None

    def fetch_upstream_simple(self, package_name: str) -> Optional[List[Dict[str, Any]]]:
        clean_pkg = canonicalize_name(package_name)
        url = f"{self.upstream_simple_url}/{clean_pkg}/"
        resp = self.http.get(
            url,
            headers={
                "Accept": "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.5, text/html;q=0.3"
            },
            timeout=self.timeout_seconds,
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()

        content_type = (resp.headers.get("content-type") or "").lower()
        entries: List[Dict[str, Any]] = []

        if "json" in content_type or resp.text.lstrip().startswith("{"):
            data = resp.json()
            for f in data.get("files", []):
                filename = str(f.get("filename") or "")
                file_url = urljoin(url, str(f.get("url") or ""))
                hashes = f.get("hashes") or {}
                sha256 = str(hashes.get("sha256") or "").lower()
                if not filename or not sha256:
                    continue
                n, v = _extract_name_version_from_filename(filename, clean_pkg)
                entries.append(
                    {
                        "name": n,
                        "version": v,
                        "sha256": sha256,
                        "filename": filename,
                        "upstream_url": file_url,
                        "requires-python": f.get("requires-python"),
                        "yanked": f.get("yanked"),
                    }
                )
        else:
            parser = _SimpleHTMLParser()
            parser.feed(resp.text)
            for link in parser.links:
                raw_href = link["href"]
                abs_href = urljoin(url, raw_href)
                path_part, _, frag = abs_href.partition("#")
                filename = unquote(link["text"] or posixpath.basename(path_part.split("?")[0]))
                sha256 = ""
                for part in frag.split("&"):
                    if part.startswith("sha256="):
                        sha256 = part.split("=", 1)[1].strip().lower()
                if not filename or not sha256:
                    continue
                n, v = _extract_name_version_from_filename(filename, clean_pkg)
                entries.append(
                    {
                        "name": n,
                        "version": v,
                        "sha256": sha256,
                        "filename": filename,
                        "upstream_url": abs_href,
                        "requires-python": link.get("requires-python"),
                        "yanked": link.get("yanked"),
                    }
                )

        self.register_package_files(clean_pkg, entries)
        return entries


class _ProxyRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("Proxy HTTP: " + format, *args)

    def _send_response_bytes(
        self,
        status_code: int,
        body: bytes,
        *,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _check_local_token(self) -> bool:
        expected = self.server.local_token  # type: ignore[attr-defined]
        auth = self.headers.get("Authorization") or ""
        if not auth.lower().startswith("basic "):
            return False
        b64_part = auth.split(" ", 1)[1].strip()
        try:
            decoded = base64.b64decode(b64_part).decode("utf-8")
        except Exception:
            return False
        if ":" in decoded:
            user, password = decoded.split(":", 1)
            return hmac.compare_digest(password, expected) or hmac.compare_digest(user, expected)
        return hmac.compare_digest(decoded, expected)

    def _require_auth(self) -> bool:
        if self._check_local_token():
            return True
        self._send_response_bytes(
            HTTPStatus.UNAUTHORIZED,
            b"Unauthorized: valid local PackGuard proxy token required.",
            extra_headers={"WWW-Authenticate": 'Basic realm="PackGuard Local PyPI Proxy"'},
        )
        return False

    def _check_session_and_backend(self) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Verify laptop credentials & active session.
        Returns (ok, agent_token, session_token).
        On failure sends 503 'PackGuard session inactive.'.
        """
        agent_token, _ = agent_config.get_credentials()
        if not agent_token:
            self._send_response_bytes(
                HTTPStatus.SERVICE_UNAVAILABLE,
                b"PackGuard session inactive.",
            )
            return False, None, None

        client = self.server.build_client()  # type: ignore[attr-defined]
        try:
            sess = ensure_active_session(client, agent_token)
        except UnauthorizedError:
            self._send_response_bytes(
                HTTPStatus.SERVICE_UNAVAILABLE,
                b"PackGuard session inactive.",
            )
            return False, None, None

        require_session = self.server.require_session  # type: ignore[attr-defined]
        if require_session is True and not sess.active:
            self._send_response_bytes(
                HTTPStatus.SERVICE_UNAVAILABLE,
                b"PackGuard session inactive.",
            )
            return False, None, None

        if not sess.allowed:
            self._send_response_bytes(
                HTTPStatus.SERVICE_UNAVAILABLE,
                b"PackGuard session inactive.",
            )
            return False, None, None

        # If backend was unreachable AND we do not have an offline-verified session JWT, return 503
        if not sess.active and not sess.offline_cached and "unreachable" in (sess.message or "").lower():
            self._send_response_bytes(
                HTTPStatus.SERVICE_UNAVAILABLE,
                b"PackGuard session inactive.",
            )
            return False, None, None

        return True, agent_token, sess.session_token

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]

        if path == "/healthz":
            self._send_response_bytes(
                HTTPStatus.OK,
                b'{"status":"ok"}',
                content_type="application/json",
            )
            return

        if not self._require_auth():
            return

        if path in ("/simple", "/simple/"):
            ok, _, _ = self._check_session_and_backend()
            if not ok:
                return
            html = "<!DOCTYPE html><html><head><title>PackGuard Simple Index</title></head><body></body></html>"
            self._send_response_bytes(HTTPStatus.OK, html.encode("utf-8"), content_type="text/html; charset=utf-8")
            return

        # PEP 503 package index: /simple/<pkg>/ or /simple/<pkg>
        m_simple = re.match(r"^/simple/([^/]+)/?$", path)
        if m_simple:
            self._handle_simple_package(unquote(m_simple.group(1)))
            return

        # Gated package file download: /packages/<name>/<version>/<sha256>/<filename>
        m_pkg = re.match(r"^/packages/([^/]+)/([^/]+)/([0-9a-fA-F]+)/([^/]+)$", path)
        if m_pkg:
            self._handle_package_download(
                clean_name=canonicalize_name(unquote(m_pkg.group(1))),
                version=unquote(m_pkg.group(2)),
                expected_sha256=m_pkg.group(3).lower(),
                filename=unquote(m_pkg.group(4)),
            )
            return

        self._send_response_bytes(HTTPStatus.NOT_FOUND, b"Not Found")

    def _handle_simple_package(self, package_name: str) -> None:
        ok, _, _ = self._check_session_and_backend()
        if not ok:
            return

        clean_pkg = canonicalize_name(package_name)
        try:
            entries = self.server.fetch_upstream_simple(clean_pkg)  # type: ignore[attr-defined]
        except Exception as exc:
            self._send_response_bytes(
                HTTPStatus.BAD_GATEWAY,
                f"Upstream PyPI error: {exc}".encode("utf-8"),
            )
            return

        if entries is None:
            self._send_response_bytes(HTTPStatus.NOT_FOUND, b"Package not found on PyPI")
            return

        accept = (self.headers.get("Accept") or "").lower()
        wants_json = "application/vnd.pypi.simple.v1+json" in accept and "html" not in accept.split(",")[0]

        if wants_json:
            files_json = []
            for e in entries:
                local_href = f"/packages/{e['name']}/{quote(e['version'])}/{e['sha256']}/{quote(e['filename'])}"
                entry_obj: Dict[str, Any] = {
                    "filename": e["filename"],
                    "url": local_href,
                    "hashes": {"sha256": e["sha256"]},
                }
                if e.get("requires-python") is not None:
                    entry_obj["requires-python"] = e["requires-python"]
                if e.get("yanked") is not None:
                    entry_obj["yanked"] = e["yanked"]
                files_json.append(entry_obj)
            payload = json.dumps(
                {"meta": {"api-version": "1.1"}, "name": clean_pkg, "files": files_json}
            ).encode("utf-8")
            self._send_response_bytes(
                HTTPStatus.OK, payload, content_type="application/vnd.pypi.simple.v1+json"
            )
            return

        lines = [
            "<!DOCTYPE html>",
            "<html>",
            f"<head><title>Links for {clean_pkg}</title><meta name=\"pypi:repository-version\" content=\"1.0\"></head>",
            "<body>",
            f"<h1>Links for {clean_pkg}</h1>",
        ]
        for e in entries:
            local_href = f"/packages/{e['name']}/{quote(e['version'])}/{e['sha256']}/{quote(e['filename'])}#sha256={e['sha256']}"
            attrs = [f'href="{local_href}"']
            if e.get("requires-python"):
                rp = str(e["requires-python"]).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
                attrs.append(f'data-requires-python="{rp}"')
            if e.get("yanked"):
                attrs.append('data-yanked=""')
            lines.append(f"<a {' '.join(attrs)}>{e['filename']}</a><br/>")
        lines.append("</body></html>")
        html = "\n".join(lines).encode("utf-8")
        self._send_response_bytes(HTTPStatus.OK, html, content_type="text/html; charset=utf-8")

    def _handle_package_download(
        self,
        *,
        clean_name: str,
        version: str,
        expected_sha256: str,
        filename: str,
    ) -> None:
        ok, agent_token, session_token = self._check_session_and_backend()
        if not ok or not agent_token:
            return

        # 1. Check shared decision cache (shim + proxy share decisions)
        cached = get_cached_decision(clean_name, version, expected_sha256)
        verdict: Optional[str] = cached["verdict"] if cached else None
        reason: str = cached.get("reason", "Blocked by PackGuard policy") if cached else ""

        # 2. Cache miss -> request decision on demand from backend
        if verdict is None:
            client = self.server.build_client()  # type: ignore[attr-defined]
            is_sdist = not (filename.endswith(".whl") or filename.endswith(".egg"))
            req_item = {
                "name": clean_name,
                "version": version,
                "sha256": expected_sha256,
                "filename": filename,
                "needs_build": is_sdist,
                "parent": clean_name,
            }
            try:
                batch = client.evaluate_batch(
                    requested=[clean_name],
                    items=[req_item],
                    token=agent_token,
                    session_token=session_token,
                )
            except SessionRequiredError:
                self._send_response_bytes(HTTPStatus.SERVICE_UNAVAILABLE, b"PackGuard session inactive.")
                return
            except (UnauthorizedError, APIError):
                self._send_response_bytes(HTTPStatus.SERVICE_UNAVAILABLE, b"PackGuard session inactive.")
                return

            verdict = str(batch.get("verdict") or "BLOCK")
            item_res = (batch.get("items") or [{}])[0]
            reason = (
                item_res.get("hard_rule_triggered")
                or (item_res.get("reasons") or [None])[0]
                or batch.get("message")
                or "Blocked by PackGuard policy"
            )

            if verdict == "PENDING_APPROVAL":
                timeout_sec = int(batch.get("approval_timeout_seconds") or 120)
                wait_res = wait_for_phone_approval(
                    client=client,
                    token=agent_token,
                    install_id=str(batch.get("install_id") or ""),
                    pending_items=[it for it in batch.get("items", []) if it.get("verdict") == "PENDING_APPROVAL"],
                    timeout_seconds=timeout_sec,
                )
                verdict = "ALLOW" if wait_res.approved else "BLOCK"
                reason = wait_res.message
                put_cached_decision(
                    clean_name,
                    version,
                    expected_sha256,
                    verdict=verdict,
                    score=float(item_res.get("score", 0.0)),
                    reason=reason,
                    install_id=str(batch.get("install_id") or ""),
                )
            else:
                save_batch_decisions(batch, [req_item])

        # 3. Enforce ALLOW vs BLOCK (403 with reason)
        if verdict != "ALLOW":
            msg = f"PackGuard blocked {clean_name}=={version}: {reason}"
            self._send_response_bytes(HTTPStatus.FORBIDDEN, msg.encode("utf-8"))
            return

        # 4. Resolve upstream URL and stream/verify exact SHA-256 before serving
        upstream_url = self.server.resolve_upstream_url(  # type: ignore[attr-defined]
            clean_name, version, expected_sha256, filename
        )
        if not upstream_url:
            self._send_response_bytes(
                HTTPStatus.NOT_FOUND,
                f"Upstream package artifact not found for {clean_name}=={version}".encode("utf-8"),
            )
            return

        try:
            dl = self.server.http.get(  # type: ignore[attr-defined]
                upstream_url, timeout=self.server.timeout_seconds  # type: ignore[attr-defined]
            )
            dl.raise_for_status()
            content = dl.content
        except Exception as exc:
            self._send_response_bytes(
                HTTPStatus.BAD_GATEWAY,
                f"Failed to download artifact from upstream PyPI: {exc}".encode("utf-8"),
            )
            return

        actual_sha = hashlib.sha256(content).hexdigest().lower()
        if actual_sha != expected_sha256:
            self._send_response_bytes(
                HTTPStatus.FORBIDDEN,
                (
                    f"SHA-256 hash mismatch for {clean_name}=={version}: "
                    f"expected {expected_sha256[:12]}..., got {actual_sha[:12]}..."
                ).encode("utf-8"),
            )
            return

        self._send_response_bytes(
            HTTPStatus.OK,
            content,
            content_type="application/octet-stream",
        )


def build_proxy_index_url(port: int, local_token: str) -> str:
    return f"http://packguard:{local_token}@127.0.0.1:{port}/simple"


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def get_proxy_status() -> Dict[str, Any]:
    state_file = agent_config._PROXY_STATE_FILE
    if not state_file.exists():
        return {"running": False, "port": agent_config.get_proxy_port(), "pid": None}
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
        pid = int(state.get("pid") or 0)
        port = int(state.get("port") or agent_config.get_proxy_port())
        token = state.get("token") or ""
        alive = _is_pid_running(pid)
        if not alive:
            return {"running": False, "port": port, "pid": None}
        # Probe localhost /healthz quickly
        try:
            r = requests.get(f"http://127.0.0.1:{port}/healthz", timeout=1.0)
            healthy = r.status_code == 200
        except Exception:
            healthy = alive
        return {
            "running": healthy,
            "pid": pid,
            "port": port,
            "token": token,
            "index_url": build_proxy_index_url(port, token) if token else None,
        }
    except Exception:
        return {"running": False, "port": agent_config.get_proxy_port(), "pid": None}


def start_proxy_daemon(port: Optional[int] = None, foreground: bool = False) -> Dict[str, Any]:
    bind_port = int(port if port is not None else agent_config.get_proxy_port())
    local_token = agent_config.get_or_create_proxy_token()

    if foreground:
        server = PackGuardProxyServer(("127.0.0.1", bind_port), local_token=local_token)
        actual_port = server.server_address[1]
        agent_config._CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        agent_config._PROXY_STATE_FILE.write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "port": actual_port,
                    "token": local_token,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            server.server_close()
            if agent_config._PROXY_STATE_FILE.exists():
                agent_config._PROXY_STATE_FILE.unlink()
        return {"running": False, "port": actual_port, "pid": os.getpid()}

    existing = get_proxy_status()
    if existing.get("running"):
        return existing

    cmd = [sys.executable, "-m", "packguard_agent.proxy", "--port", str(bind_port), "--foreground"]
    kwargs: Dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform.startswith("win"):
        kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    else:
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **kwargs)

    # Wait briefly for proxy_state.json and /healthz
    deadline = time.time() + 5.0
    while time.time() < deadline:
        st = get_proxy_status()
        if st.get("running"):
            return st
        time.sleep(0.15)

    return {
        "running": _is_pid_running(proc.pid),
        "pid": proc.pid,
        "port": bind_port,
        "token": local_token,
        "index_url": build_proxy_index_url(bind_port, local_token),
    }


def stop_proxy_daemon() -> bool:
    state_file = agent_config._PROXY_STATE_FILE
    stopped = False
    if state_file.exists():
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
            pid = int(state.get("pid") or 0)
            if pid > 0 and _is_pid_running(pid):
                try:
                    os.kill(pid, signal.SIGTERM)
                    stopped = True
                except Exception:
                    pass
        except Exception:
            pass
        try:
            state_file.unlink()
        except Exception:
            pass
    return stopped


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="PackGuard Local PEP 503 PyPI Proxy")
    parser.add_argument("--port", type=int, default=agent_config.get_proxy_port())
    parser.add_argument("--foreground", action="store_true", default=True)
    args = parser.parse_args(argv)
    start_proxy_daemon(port=args.port, foreground=True)


if __name__ == "__main__":
    main()
