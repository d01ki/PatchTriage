"""Standard-library HTTP server backing the PatchTriage GUI.

No web framework: one ThreadingHTTPServer + a small router. The browser reads
uploaded files client-side and POSTs their text as JSON, so there is no
multipart parsing. Binds to localhost only.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
from functools import lru_cache
import os
import re
import secrets
import threading
import time
import webbrowser
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from importlib.metadata import PackageNotFoundError, version
from urllib.parse import urlsplit

from .. import fleet as fleetmod
from .. import targets as tstore
from ..dedup import legacy_finding_key
from ..ingest.sbom import is_sbom
from ..ingest.parsers import (ScannerFormatError, sniff_format,
                              validate_scanner_document)
from ..repository import (
    RepositoryAccessDeniedError,
    RepositoryError,
    RepositoryFetchError,
    RepositoryNotFoundError,
    RepositoryRateLimitError,
    RepositoryTooLargeError,
    acquire_repository_evidence,
    generic_repository_enabled,
)
from ..triage.providers import has_ai_configuration, resolve_provider_name
from .page import INDEX_HTML
from . import continuous
from .runner import MAX_WEB_SSVC_INPUTS, public_ai_finding_limit, run_target

MAX_REQUEST_BYTES = int(os.environ.get("PATCHTRIAGE_MAX_REQUEST_BYTES", 20 * 1024 * 1024))
MAX_SOURCE_BYTES = int(os.environ.get("PATCHTRIAGE_MAX_SOURCE_BYTES", 16 * 1024 * 1024))
MAX_TARGETS_PER_SESSION = int(os.environ.get("PATCHTRIAGE_MAX_TARGETS", 25))
MAX_SESSION_SOURCE_BYTES = int(
    os.environ.get("PATCHTRIAGE_MAX_SESSION_SOURCE_BYTES", 64 * 1024 * 1024))
MAX_ACTIVE_JOBS_PER_SESSION = int(
    os.environ.get("PATCHTRIAGE_MAX_ACTIVE_JOBS_PER_SESSION", 3))
MAX_ACTIVE_JOBS_GLOBAL = int(
    os.environ.get("PATCHTRIAGE_MAX_ACTIVE_JOBS_GLOBAL", 20))
MAX_RETAINED_JOBS = int(os.environ.get("PATCHTRIAGE_MAX_RETAINED_JOBS", 500))
MAX_FLEET_IMPORT_REPOS = int(
    os.environ.get("PATCHTRIAGE_MAX_FLEET_IMPORT_REPOS", 15))
SESSION_COOKIE = "patchtriage_session"
SESSION_TTL_SECONDS = 6 * 60 * 60
_RUN_LOCKS: dict[tuple[str, str], threading.Lock] = {}
_RUN_LOCKS_GUARD = threading.Lock()
_JOB_LOCK = threading.RLock()
_JOBS: dict[str, dict] = {}
_RUN_SLOTS = threading.BoundedSemaphore(
    max(1, int(os.environ.get("PATCHTRIAGE_MAX_CONCURRENT_RUNS", 2))))
_IMPORT_SLOTS = threading.BoundedSemaphore(
    max(1, int(os.environ.get("PATCHTRIAGE_MAX_CONCURRENT_IMPORTS", 2))))
# Repository and fleet imports run as background jobs so a slow provider
# never holds an HTTP request (and a reverse proxy's timeout) open.
def _env_seconds(name: str, default: float) -> float:
    """A positive number of seconds from the environment, else the default."""
    try:
        value = float(os.environ.get(name, default))
    except ValueError:
        return default
    return value if value >= 1 else default


IMPORT_DEADLINE_SECONDS = _env_seconds(
    "PATCHTRIAGE_IMPORT_DEADLINE_SECONDS", 600.0)


def _env_count(name: str, default: int) -> int:
    """A non-negative whole number from the environment, else the default."""
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        return default
    return value if value >= 0 else default


# Public AI runs spend the operator's key. Per-session limits do not bound
# that (a visitor can drop the cookie), so the budget is server-wide.
PUBLIC_AI_RUNS_PER_HOUR = _env_count("PATCHTRIAGE_PUBLIC_AI_RUNS_PER_HOUR", 10)
_AI_RUN_STARTS: list[float] = []   # guarded by _JOB_LOCK
_IMPORTS: dict[str, dict] = {}
_ACTIVE_STATES = frozenset({"queued", "running"})

# Outfit, Inter and JetBrains Mono are bundled with their OFL licenses.
_FONT_NAME = re.compile(r"[A-Za-z0-9-]+\.woff2")


def _font_bytes(name: str) -> bytes | None:
    if not _FONT_NAME.fullmatch(name):
        return None
    try:
        return (resources.files(__package__) / "fonts" / name).read_bytes()
    except OSError:
        return None


try:
    APP_VERSION = version("patchtriage")
except PackageNotFoundError:
    APP_VERSION = "development"


MAX_CONNECTIONS = 128
REQUEST_SOCKET_TIMEOUT_SECONDS = 30
# The socket timeout only limits silence. This limits receiving a request.
REQUEST_DEADLINE_SECONDS = _env_seconds(
    "PATCHTRIAGE_REQUEST_DEADLINE_SECONDS", 120.0)
MAX_PUBLIC_WORKSPACES = 1000
WORKSPACE_CLEANUP_INTERVAL_SECONDS = 60.0
_last_workspace_cleanup = float("-inf")


def _retention():
    return 30*86400 if continuous.ACTIVE and not _is_public_mode() else SESSION_TTL_SECONDS


def _is_public_mode() -> bool:
    return os.environ.get(
        "PATCHTRIAGE_DEPLOYMENT_MODE", "local").strip().lower() == "public"


def _ai_available() -> bool:
    """Anonymous visitors spend the operator's AI budget only by opt-in."""
    if not has_ai_configuration():
        return False
    if not _is_public_mode():
        return True
    # A zero hourly budget turns public AI off rather than offering a
    # backend that every run would be refused.
    return PUBLIC_AI_RUNS_PER_HOUR > 0 and os.environ.get(
        "PATCHTRIAGE_PUBLIC_AI", "").strip().lower() in {"1", "true", "yes", "on"}


def _allowed_hosts() -> set[str] | None:
    """Host names this server answers to; None accepts any Host.

    A public deployment names its hostname behind the proxy. Local servers
    default to loopback, which is what defeats DNS rebinding.
    """
    configured = {
        host.strip().lower() for host in
        os.environ.get("PATCHTRIAGE_ALLOWED_HOSTS", "").split(",")
        if host.strip()}
    loopback = {"localhost", "127.0.0.1", "::1"}  # the container healthcheck
    if configured:
        return configured | loopback
    return None if _is_public_mode() else loopback


class _DeadlineReader(io.RawIOBase):
    """Request bytes, until a fixed time after the connection opened."""

    def __init__(self, connection, idle):
        self._connection, self._idle = connection, idle
        self._end = time.monotonic() + REQUEST_DEADLINE_SECONDS

    def readable(self):
        return True

    def readinto(self, buffer):
        left = self._end - time.monotonic()
        if left <= 0:
            raise TimeoutError("request deadline exceeded")
        self._connection.settimeout(min(self._idle, left))
        try:
            return self._connection.recv_into(buffer)
        finally:
            self._connection.settimeout(self._idle)


class _BoundedHTTPServer(ThreadingHTTPServer):
    """Drop connections beyond a fixed number instead of adding threads."""

    def __init__(self, *args, **kwargs):
        self._connection_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()


@lru_cache(maxsize=4)
def _script_hashes(html: str) -> str:
    """CSP sources for the scripts shipped in one of our own page constants.

    Only these exact scripts run, so text injected through a feed or a scan
    file cannot execute. Reports contain findings and get no script at all.
    """
    return " ".join(
        "'sha256-" + base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode() + "'"
        for script in re.findall(r"<script>(.*?)</script>", html, re.DOTALL))


def _validate_backend(backend: str) -> str:
    allowed = {"rules"}
    if _ai_available():
        allowed.update(("ai", "cascade"))
        # Existing API clients may still send the pre-0.7 backend name.
        if resolve_provider_name() == "anthropic":
            allowed.add("claude")
    if backend not in allowed:
        raise RequestError("backend is not available")
    return backend


def _generic_repository_enabled() -> bool:
    return generic_repository_enabled()


def _github_import_token() -> str:
    """Keep the anonymous hosted importer strictly public-only.

    A token configured for advisory enrichment can also grant access to private
    repositories.  Passing it through an anonymous public endpoint would let a
    caller probe repositories that the service account can read.  Local/Docker
    deployments remain able to use their own token for rate limits or private
    workspaces under the operator's control.
    """
    if _is_public_mode():
        return ""  # None would make the fetchers fall back to GITHUB_TOKEN.
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")


def _exception_message(exc: Exception) -> str:
    """Avoid exposing server paths or connector internals on the public GUI."""
    if os.environ.get(
            "PATCHTRIAGE_DEPLOYMENT_MODE", "local").lower() == "public":
        return "assessment failed; retry or use a local deployment for diagnostics"
    return f"{type(exc).__name__}: {exc}"


def _public_job(job: dict) -> dict:
    # Workers mutate job state asynchronously. Snapshot under the same lock so
    # HTTP serialization never iterates a changing dictionary.
    with _JOB_LOCK:
        snapshot = dict(job)
    workspace = snapshot.pop("workspace", "")
    if snapshot.get("state") == "succeeded":
        summary = tstore.load_summary(snapshot["target_id"], workspace)
        if summary is None:
            snapshot["state"] = "failed"
            snapshot["error"] = "completed assessment summary is unavailable"
        else:
            snapshot["summary"] = summary
    return snapshot


def _prune_terminal_locked(store: dict[str, dict],
                           active_states: frozenset[str]) -> None:
    """Drop finished jobs past the session TTL, then all but the newest
    MAX_RETAINED_JOBS. Active jobs are never touched, so no worker is
    orphaned. Callers hold _JOB_LOCK."""
    cutoff = time.time() - _retention()
    terminal = sorted(
        ((job_id, job) for job_id, job in store.items()
         if job.get("state") not in active_states),
        key=lambda item: item[1].get("finished_at", 0), reverse=True)
    for index, (job_id, job) in enumerate(terminal):
        if (job.get("finished_at", 0) < cutoff
                or index >= max(1, MAX_RETAINED_JOBS)):
            store.pop(job_id, None)



def _prune_jobs_locked() -> None:
    _prune_terminal_locked(_JOBS, _ACTIVE_STATES)


def _cleanup_expired_workspaces() -> int:
    with _JOB_LOCK:
        active_workspaces = {
            job["workspace"] for job in _JOBS.values()
            if job.get("state") in _ACTIVE_STATES
        } | {
            job["workspace"] for job in _IMPORTS.values()
            if job.get("state") in _ACTIVE_STATES
        }
    return tstore.cleanup_workspaces(
        _retention(), exclude_workspace_ids=active_workspaces)


def _maybe_cleanup_expired_workspaces() -> None:
    """Scanning every session on each new one would let requests pile up."""
    global _last_workspace_cleanup
    now = time.monotonic()
    with _JOB_LOCK:
        if now - _last_workspace_cleanup < WORKSPACE_CLEANUP_INTERVAL_SECONDS:
            return
        _last_workspace_cleanup = now
    _cleanup_expired_workspaces()


def _execute_job(job_id: str) -> None:
    with _JOB_LOCK:
        job = _JOBS.get(job_id)
        if not job:
            return
        workspace = job["workspace"]
        target_id = job["target_id"]
        backend = job["backend"]
        job["state"] = "queued"
    try:
        with _RUN_SLOTS:
            with _JOB_LOCK:
                job = _JOBS.get(job_id)
                if not job:
                    return
                job["state"] = "running"
                job["started_at"] = time.time()
            target = tstore.get_target(target_id, workspace)
            if not target:
                raise ValueError("target was deleted before the run started")
            with _RUN_LOCKS_GUARD:
                run_lock = _RUN_LOCKS.setdefault(
                    (workspace, target_id), threading.Lock())
            with run_lock:
                run_target(
                    target, backend=backend, use_nvd=True,
                    nvd_api_key=os.environ.get("NVD_API_KEY"),
                    workspace_id=workspace,
                )
            with _JOB_LOCK:
                job = _JOBS.get(job_id)
                if job:
                    job.update(state="succeeded", finished_at=time.time())
                    _prune_jobs_locked()
    except Exception as exc:
        with _JOB_LOCK:
            job = _JOBS.get(job_id)
            if job:
                job.update(state="failed",
                           error=_exception_message(exc),
                           finished_at=time.time())
                _prune_jobs_locked()


def _reserve_public_ai_run_locked() -> None:
    """Count one AI run against the server-wide hourly budget, or refuse.

    Refusing before the run starts means nothing is sent to the provider;
    the rules backend stays available. Local deployments use their own key
    and are not limited here.
    """
    if not _is_public_mode():
        return
    now = time.time()
    _AI_RUN_STARTS[:] = [t for t in _AI_RUN_STARTS if now - t < 3600]
    if len(_AI_RUN_STARTS) >= PUBLIC_AI_RUNS_PER_HOUR:
        raise RequestError(
            "this server's hourly AI assessment budget is used up; choose "
            "the rules backend or retry later", 429,
            code="ai_budget_exhausted")
    _AI_RUN_STARTS.append(now)


def _start_job(workspace: str, target_id: str, backend: str) -> dict:
    target = tstore.get_target(target_id, workspace)
    if target is None:
        raise RequestError("no such target", 404)
    with _JOB_LOCK:
        _prune_jobs_locked()
        active = next((job for job in _JOBS.values()
                       if job["workspace"] == workspace
                       and job["target_id"] == target_id
                       and job["state"] in _ACTIVE_STATES), None)
        if active:
            return active
        active_jobs = [job for job in _JOBS.values()
                       if job["state"] in _ACTIVE_STATES]
        if len(active_jobs) >= MAX_ACTIVE_JOBS_GLOBAL:
            raise RequestError("assessment queue is full; retry later", 429)
        if sum(job["workspace"] == workspace for job in active_jobs) >= \
                MAX_ACTIVE_JOBS_PER_SESSION:
            raise RequestError(
                "anonymous workspace assessment limit reached; wait for an "
                "active run to finish", 429)
        if backend != "rules":
            _reserve_public_ai_run_locked()
        job_id = secrets.token_hex(12)
        job = {
            "job_id": job_id, "workspace": workspace,
            "target_id": target_id, "backend": backend,
            "state": "queued", "created_at": time.time(),
            "input_revision": int(target.get("input_revision") or 0),
            "source_sha256": str(target.get("source_sha256") or ""),
        }
        _JOBS[job_id] = job
    threading.Thread(target=_execute_job, args=(job_id,), daemon=True).start()
    return job


class RequestError(ValueError):
    def __init__(self, message: str, status: int = 400, code: str = ""):
        super().__init__(message)
        self.status = status
        # A stable code lets clients tell a final refusal from a 429 that
        # is worth retrying.
        self.code = code

    def payload(self) -> dict:
        return {"error": str(self), **({"error_code": self.code}
                                       if self.code else {})}


# ------------------------------------------------------------ import jobs
def _public_import(job: dict) -> dict:
    with _JOB_LOCK:
        snapshot = dict(job)
    for internal in ("workspace", "key", "deadline", "cancel_requested"):
        snapshot.pop(internal, None)
    # Server-measured, so the browser's clock never skews the progress.
    snapshot["elapsed_seconds"] = round(
        (snapshot.get("finished_at") or time.time())
        - snapshot["created_at"], 1)
    return snapshot


def _prune_imports_locked() -> None:
    _prune_terminal_locked(_IMPORTS, _ACTIVE_STATES)


def _import_stop(import_id: str) -> tuple[str, int]:
    """Why an import must stop now, with the status it reports, or ("", 0)."""
    with _JOB_LOCK:
        job = _IMPORTS.get(import_id)
        if job is None or job.get("cancel_requested"):
            return "import was cancelled", 409
        if time.monotonic() > job["deadline"]:
            return (f"import exceeded its {job['deadline_seconds']:g}-second "
                    "time budget", 504)
    return "", 0


def _execute_import(import_id: str, work) -> None:
    """Run ``work(import_id) -> (status, payload)``; always free the slot."""
    try:
        with _JOB_LOCK:
            job = _IMPORTS.get(import_id)
            if job:
                job.update(state="running", started_at=time.time())
        try:
            status, payload = work(import_id)
        except Exception as exc:
            status, payload = 500, {"error": _exception_message(exc)}
        with _JOB_LOCK:
            job = _IMPORTS.get(import_id)
            if job:
                if job.get("cancel_requested"):
                    # A fleet import stops between repositories and still
                    # returns what it imported; keep that as the result.
                    job.update(state="cancelled", error="import was cancelled",
                               error_status=409)
                    if status < 400:
                        job["result"] = payload
                elif status < 400:
                    job.update(state="succeeded", result=payload)
                else:
                    job.update(
                        state="failed",
                        error=str(payload.get("error") or "import failed"),
                        error_status=status)
                job["finished_at"] = time.time()
                _prune_imports_locked()
    finally:
        _IMPORT_SLOTS.release()


def _start_import(workspace: str, kind: str, target_id: str, key: str,
                  work) -> dict:
    """Queue one import; an identical active import is returned instead."""
    with _JOB_LOCK:
        _prune_imports_locked()
        for job in _IMPORTS.values():
            if (job["workspace"] == workspace and job["kind"] == kind
                    and job["target_id"] == target_id
                    and job["state"] in _ACTIVE_STATES):
                if job["key"] == key:
                    return job
                raise RequestError(
                    "another import is already running here; wait for it "
                    "or cancel it first", 409)
        if not _IMPORT_SLOTS.acquire(blocking=False):
            raise RequestError(
                "repository import capacity is busy; retry later", 429)
        import_id = secrets.token_hex(12)
        job = {
            "import_id": import_id, "kind": kind, "workspace": workspace,
            "target_id": target_id, "key": key, "state": "queued",
            "created_at": time.time(),
            "deadline": time.monotonic() + IMPORT_DEADLINE_SECONDS,
            "deadline_seconds": IMPORT_DEADLINE_SECONDS,
        }
        _IMPORTS[import_id] = job
    try:
        threading.Thread(target=_execute_import, args=(import_id, work),
                         daemon=True).start()
    except BaseException:
        with _JOB_LOCK:
            _IMPORTS.pop(import_id, None)
        _IMPORT_SLOTS.release()
        raise
    return job


def _repository_error(exc: Exception) -> tuple[int, dict]:
    for error_type, status in (
            (RepositoryRateLimitError, 429), (RepositoryAccessDeniedError, 403),
            (RepositoryNotFoundError, 404), (RepositoryTooLargeError, 413),
            (RepositoryFetchError, 502), (RepositoryError, 400),
            (ValueError, 400)):
        if isinstance(exc, error_type):
            return status, {"error": str(exc)}
    raise exc


def _repository_import_work(workspace: str, target_id: str,
                            repository_url: str, baseline_sha256: str):
    def work(import_id: str) -> tuple[int, dict]:
        try:
            evidence = acquire_repository_evidence(
                repository_url,
                github_token=_github_import_token(),
                max_bytes=MAX_SOURCE_BYTES,
                allow_generic=_generic_repository_enabled(),
            )
        except (RepositoryError, ValueError) as exc:
            return _repository_error(exc)
        content, fmt = evidence.content, evidence.format
        provenance = evidence.provenance
        reason, status = _import_stop(import_id)
        if reason:
            return status, {"error": f"{reason}; nothing was saved"}
        size = len(content.encode("utf-8"))
        if size > MAX_SOURCE_BYTES:
            return 413, {"error": f"repository evidence exceeds the "
                                  f"{MAX_SOURCE_BYTES} byte limit"}
        target = tstore.get_target(target_id, workspace)
        if target is None:
            return 404, {"error": "target was deleted during the import; "
                                  "nothing was saved"}
        if str(target.get("source_sha256") or "") != baseline_sha256:
            # Newer evidence arrived meanwhile; never overwrite it with
            # the result of an older request.
            return 409, {"error": "this target's evidence changed while the "
                                  "import ran; nothing was saved"}
        filename = (
            provenance["repository"].replace("/", "_") + f".{fmt}.json")
        try:
            tstore.save_source(
                target_id, content, fmt, workspace,
                filename=filename, source_kind="repository",
                provenance=provenance,
                max_workspace_source_bytes=MAX_SESSION_SOURCE_BYTES,
            )
        except tstore.SourceQuotaError as exc:
            return 413, {"error": str(exc)}
        except KeyError:
            return 404, {"error": "target was deleted during the import; "
                                  "nothing was saved"}
        refreshed = tstore.get_target(target_id, workspace) or target
        return 200, {
            "ok": True, "format": fmt, "filename": filename,
            "sha256": refreshed.get("source_sha256", ""),
            "size": size, "provenance": provenance,
        }
    return work


def _fleet_import_work(workspace: str, owner_url: str, options: dict):
    def work(import_id: str) -> tuple[int, dict]:
        try:
            report = fleetmod.import_fleet(
                owner_url,
                workspace_id=workspace,
                github_token=_github_import_token(),
                max_targets=MAX_TARGETS_PER_SESSION,
                max_workspace_source_bytes=MAX_SESSION_SOURCE_BYTES,
                should_stop=lambda: _import_stop(import_id)[0],
                **options,
            )
        except (RepositoryError, ValueError) as exc:
            return _repository_error(exc)
        return 200, report
    return work


def _detect_format(content: str) -> str:
    try:
        data = json.loads(content)
    except (ValueError, RecursionError):
        return ""
    return is_sbom(data) or sniff_format(data) or ""


def _public_target(target: dict | None) -> dict | None:
    """Return GUI-safe target metadata without server paths or overrides."""
    if target is None:
        return None
    result = dict(target)
    result["source_file"] = bool(result.get("source_file"))
    result.pop("ssvc_overrides", None)
    return result


class Handler(BaseHTTPRequestHandler):
    timeout = REQUEST_SOCKET_TIMEOUT_SECONDS
    server_version = "PatchTriage"

    def setup(self):
        super().setup()
        self.rfile.close()
        self.rfile = io.BufferedReader(_DeadlineReader(self.connection, self.timeout))

    # ------------------------------------------------------------ helpers
    def _workspace(self) -> str:
        existing = getattr(self, "_workspace_id", None)
        if existing:
            return existing
        value = ""
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            morsel = cookie.get(SESSION_COOKIE)
            value = morsel.value if morsel else ""
        except CookieError:
            value = ""
        if not re.fullmatch(r"[0-9a-f]{32}", value):
            value = secrets.token_hex(16)
            _maybe_cleanup_expired_workspaces()
        tstore.touch_workspace(value)
        self._workspace_id = value
        return value

    def _session_cookie(self) -> str:
        value = self._workspace()
        secure_mode = os.environ.get(
            "PATCHTRIAGE_COOKIE_SECURE", "auto").strip().lower()
        if secure_mode not in {"auto", "true", "false"}:
            secure_mode = "auto"
        forwarded_proto = self.headers.get(
            "X-Forwarded-Proto", "").split(",", 1)[0].strip().lower()
        is_secure = (secure_mode == "true" or
                     secure_mode == "auto" and forwarded_proto == "https")
        secure = "; Secure" if is_secure else ""
        return (
            f"{SESSION_COOKIE}={value}; Path=/; Max-Age={_retention()}; "
            f"HttpOnly; SameSite=Strict{secure}"
        )

    def _security_headers(self, scripts: str = "'none'"):
        self.send_header("Cache-Control", "no-store")
        self.send_header("Set-Cookie", self._session_cookie())
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; connect-src 'self'; img-src 'self' data:; "
            # Reports carry their fonts, so that a saved file needs no network.
            "font-src 'self' data:; "
            f"style-src 'self' 'unsafe-inline'; script-src {scripts}; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'self'",
        )

    def _send_json(self, obj, status=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_page(self, html: str):
        return self._send(html.encode("utf-8"), scripts=_script_hashes(html))

    def _send(self, body: bytes, ctype="text/html; charset=utf-8", status=200,
              scripts: str = "'none'"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers(scripts)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].lower()
        if content_type != "application/json":
            raise RequestError("Content-Type must be application/json", 415)
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError as exc:
            raise RequestError("invalid Content-Length") from exc
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise RequestError("request body is too large", 413)
        if (_is_public_mode() and not tstore.workspace_exists(self._workspace())
                and tstore.workspace_count() >= MAX_PUBLIC_WORKSPACES):
            raise RequestError(
                "the service is at capacity; try again later", 503)
        if not length:
            return {}
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except TimeoutError as exc:
            self.close_connection = True
            raise RequestError("request body timed out", 408) from exc
        except (ValueError, RecursionError) as exc:
            raise RequestError("request body must be valid UTF-8 JSON") from exc
        if not isinstance(body, dict):
            raise RequestError("request body must be a JSON object")
        return body

    def _origin_allowed(self) -> bool:
        """Reject browser cross-site writes while allowing non-browser clients."""
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed = urlsplit(origin)
        host = self.headers.get("Host", "")
        return parsed.scheme in ("http", "https") and parsed.netloc.lower() == host.lower()

    def _host_allowed(self) -> bool:
        allowed = _allowed_hosts()
        if allowed is None:
            return True
        hostname = urlsplit(f"//{self.headers.get('Host', '')}").hostname
        return (hostname or "").lower() in allowed

    def log_message(self, *args):  # quiet by default
        pass

    # ------------------------------------------------------------ routing
    def _guard(self, fn):
        """Never drop the connection on an unhandled error — return JSON 500
        so the browser shows a message instead of a dead request."""
        try:
            if not self._host_allowed():
                raise RequestError("unrecognized Host header", 403)
            fn()
        except RequestError as exc:
            self._send_json(exc.payload(), exc.status)
        except BrokenPipeError:
            raise
        except Exception as exc:
            try:
                self._send_json({"error": _exception_message(exc)}, 500)
            except Exception:
                pass

    def do_GET(self):
        self._guard(self._do_GET)

    def do_POST(self):
        if not self._origin_allowed():
            return self._send_json({"error": "cross-origin request rejected"}, 403)
        self._guard(self._do_POST)

    def do_DELETE(self):
        if not self._origin_allowed():
            return self._send_json({"error": "cross-origin request rejected"}, 403)
        self._guard(self._do_DELETE)

    def _send_font(self, name: str):
        raw = _font_bytes(name)
        if raw is None:
            return self._send(b"not found", status=404)
        # Publicly cached assets must never carry a workspace session cookie.
        self.send_response(200)
        self.send_header("Content-Type", "font/woff2")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "public, max-age=31536000, immutable")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def _do_GET(self):
        path = self.path.split("?", 1)[0]
        if path.startswith("/fonts/"):
            return self._send_font(path[len("/fonts/"):])
        workspace = self._workspace()
        if continuous.allowed(self):
            from .dashboard import PAGE, ROUTES
            if path in ROUTES:
                return self._send_page(PAGE)
            if path == "/api/monitor":
                return self._send_json(continuous.state(workspace,self.path))
            if path == "/api/vulnerability":
                try:
                    return self._send_json(continuous.vulnerability(workspace,self.path))
                except ValueError as exc:
                    return self._send_json({"error":str(exc)},400)
        if path == "/":
            return self._send_page(INDEX_HTML)
        if path == "/api/config":
            has_ai = _ai_available()
            backends = ["rules"] + (["ai", "cascade"] if has_ai else [])
            generic_repositories = _generic_repository_enabled()
            return self._send_json({
                "backends": backends,
                "has_key": has_ai,
                "has_ai": has_ai,
                "ai_provider": resolve_provider_name() if has_ai else None,
                "capabilities": ["offline-demo", "ssvc-deployer",
                                 "epss-baseline", "kev-baseline",
                                 "reachability", "runtime-context",
                                 "vendor-advisories", "async-runs",
                                 "github-repository-sbom",
                                 "fleet-import"],
                "version": APP_VERSION,
                "build_sha": os.environ.get("PATCHTRIAGE_BUILD_SHA", "development"),
                "ui_schema_version": 2,
                "deployment_mode": os.environ.get(
                    "PATCHTRIAGE_DEPLOYMENT_MODE", "local"),
                "repository_import": {
                    "github": "dependency-graph-sbom",
                    "github_private_with_token": bool(
                        _github_import_token()),
                    "generic_https_git": (
                        "local-osv-scanner" if generic_repositories
                        else "unavailable"),
                    "executes_repository_code": False,
                },
                "data_isolation": "anonymous-session",
                "retention_hours": _retention() // 3600,
                "limits": {
                    "targets": MAX_TARGETS_PER_SESSION,
                    "source_bytes": MAX_SOURCE_BYTES,
                    "session_source_bytes": MAX_SESSION_SOURCE_BYTES,
                    "active_jobs_per_session": MAX_ACTIVE_JOBS_PER_SESSION,
                    "ssvc_review_rows": MAX_WEB_SSVC_INPUTS,
                    "fleet_import_repos": MAX_FLEET_IMPORT_REPOS,
                    **({"ai_runs_per_hour": PUBLIC_AI_RUNS_PER_HOUR,
                        "ai_findings_per_run": public_ai_finding_limit()}
                       if has_ai and _is_public_mode() else {}),
                },
                "connectors": {
                    "msrc": "public", "rhsa": "public", "usn": "public",
                    "debian": "public",
                    "ghsa": ("token" if (os.environ.get("GITHUB_TOKEN") or
                                           os.environ.get("GH_TOKEN"))
                             else "public-rate-limit"),
                },
            })
        if path == "/api/targets":
            return self._send_json([
                _public_target(target)
                for target in tstore.load_targets(workspace)
            ])
        if path == "/api/summaries":
            summaries = []
            for target in tstore.load_targets(workspace):
                summary = tstore.load_summary(target["id"], workspace)
                if summary:
                    summaries.append(summary)
            return self._send_json(summaries)
        if path == "/api/fleet/summary":
            return self._send_json(fleetmod.aggregate_fleet(workspace))
        if path == "/api/jobs":
            include_latest = "latest=1" in urlsplit(self.path).query.split("&")
            with _JOB_LOCK:
                _prune_jobs_locked()
                visible_jobs = [
                    dict(job)
                    for job in _JOBS.values()
                    if job["workspace"] == workspace
                    and (include_latest or job["state"] in _ACTIVE_STATES)
                ]
            if include_latest:
                # A refresh must recover a just-finished or failed run, but
                # never resurrect a job for superseded evidence/context.
                current = {t["id"]: t for t in tstore.load_targets(workspace)}
                latest = {}
                for job in sorted(visible_jobs, key=lambda j: j["created_at"]):
                    target = current.get(job["target_id"])
                    if (target is not None
                            and job.get("input_revision") == int(
                                target.get("input_revision") or 0)
                            and job.get("source_sha256") == str(
                                target.get("source_sha256") or "")):
                        latest[job["target_id"]] = job
                visible_jobs = list(latest.values())
            jobs = [_public_job(job) for job in visible_jobs]
            return self._send_json(jobs)
        m = re.fullmatch(r"/api/jobs/([0-9a-f]{24})", path)
        if m:
            with _JOB_LOCK:
                job = _JOBS.get(m.group(1))
                if not job or job["workspace"] != workspace:
                    return self._send_json({"error": "no such job"}, 404)
            return self._send_json(_public_job(job))
        if path == "/api/imports":
            with _JOB_LOCK:
                _prune_imports_locked()
                visible = [job for job in _IMPORTS.values()
                           if job["workspace"] == workspace
                           and job["state"] in _ACTIVE_STATES]
            return self._send_json([_public_import(job) for job in visible])
        m = re.fullmatch(r"/api/imports/([0-9a-f]{24})", path)
        if m:
            with _JOB_LOCK:
                job = _IMPORTS.get(m.group(1))
                if not job or job["workspace"] != workspace:
                    return self._send_json({"error": "no such import"}, 404)
            return self._send_json(_public_import(job))
        m = re.fullmatch(r"/report/([0-9a-f]{12})", path)
        if m:
            report = tstore.load_current_report(m.group(1), workspace)
            if report is not None:
                return self._send(report)
            return self._send(b"report not generated yet", status=404)
        return self._send(b"not found", status=404)

    def _do_POST(self):
        workspace = self._workspace()
        path = self.path.split("?", 1)[0]
        if path == "/api/monitor" and continuous.allowed(self):
            if not self.headers.get("Origin") or self.headers.get("X-PatchTriage")!="local":
                return self._send_json({"error":"same-origin request required"},403)
            body = self._read_json()
            try:
                return self._send_json(continuous.update(workspace,body))
            except Exception:
                return self._send_json({"error":"Check settings, evidence and current revision."},400)
        if path == "/api/demo":
            self._read_json()
            existing = next(
                (target for target in tstore.load_targets(workspace)
                 if target.get("demo")),
                None,
            )
            created = existing is None
            try:
                target = existing or tstore.add_target(
                    name="Demo",
                    criticality="critical",
                    internet_exposed=True,
                    reachable=True,
                    runtime_observed=True,
                    system_exposure="open",
                    mission_impact="mef_failure",
                    safety_impact="critical",
                    context_sources=["OpenTelemetry", "Falco"],
                    demo=True,
                    workspace_id=workspace,
                    max_targets=MAX_TARGETS_PER_SESSION,
                )
            except tstore.TargetLimitError as exc:
                return self._send_json({"error": str(exc)}, 429)
            fixture = (resources.files("patchtriage") / "data" / "fixtures"
                       / "trivy_sample.json")
            try:
                tstore.save_source(
                    target["id"], fixture.read_text(encoding="utf-8"), "trivy",
                    workspace_id=workspace, filename="trivy_sample.json",
                    source_kind="demo",
                    provenance={
                        "provider": "bundled-demo", "offline": True,
                        "coverage": {"status": "complete",
                                     "reason": "Bundled scanner fixture"},
                    },
                    max_workspace_source_bytes=MAX_SESSION_SOURCE_BYTES,
                    target_updates={
                        "criticality": "critical",
                        "internet_exposed": True,
                        "reachable": True,
                        "runtime_observed": True,
                        "system_exposure": "open",
                        "mission_impact": "mef_failure",
                        "safety_impact": "critical",
                        "context_sources": ["OpenTelemetry", "Falco"],
                        "ssvc_overrides": {},
                    },
                )
            except tstore.SourceQuotaError as exc:
                if created:
                    tstore.delete_target(target["id"], workspace)
                return self._send_json({"error": str(exc)}, 413)
            target = tstore.get_target(target["id"], workspace)
            return self._send_json(
                _public_target(target), 201 if created else 200)

        if path == "/api/targets":
            body = self._read_json()
            if not body.get("name"):
                return self._send_json({"error": "name is required"}, 400)
            if not isinstance(body["name"], str):
                return self._send_json({"error": "name must be text"}, 400)
            if len(tstore.load_targets(workspace)) >= MAX_TARGETS_PER_SESSION:
                return self._send_json(
                    {"error": f"target limit reached ({MAX_TARGETS_PER_SESSION})"},
                    429)
            try:
                t = tstore.add_target(
                    name=body["name"], url=body.get("url", ""),
                    criticality=body.get("criticality", "unknown"),
                    internet_exposed=body.get("internet_exposed"),
                    reachable=body.get("reachable"),
                    runtime_observed=body.get("runtime_observed"),
                    system_exposure=body.get("system_exposure", "unknown"),
                    mission_impact=body.get("mission_impact", "unknown"),
                    safety_impact=body.get("safety_impact", "unknown"),
                    publicly_exposed=body.get("publicly_exposed", "unknown"),
                    bod2604_applicability=body.get(
                        "bod2604_applicability", "unknown"),
                    context_sources=body.get("context_sources"),
                    workspace_id=workspace,
                    max_targets=MAX_TARGETS_PER_SESSION,
                )
            except tstore.TargetLimitError as exc:
                return self._send_json({"error": str(exc)}, 429)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            return self._send_json(_public_target(t), 201)

        if path == "/api/fleet/import":
            body = self._read_json()
            owner_url = body.get("owner_url")
            if not isinstance(owner_url, str) or not owner_url.strip():
                return self._send_json({"error": "owner_url is required"}, 400)
            try:
                limit = int(body.get("limit") or MAX_FLEET_IMPORT_REPOS)
            except (TypeError, ValueError, OverflowError):
                return self._send_json({"error": "limit must be a number"}, 400)
            limit = max(1, min(limit, MAX_FLEET_IMPORT_REPOS))
            context = {
                key: body[key]
                for key in fleetmod.FLEET_CONTEXT_FIELDS
                if isinstance(body.get(key), str)
            }
            options = {
                "limit": limit,
                "include_forks": bool(body.get("include_forks")),
                "include_archived": bool(body.get("include_archived")),
                "context": context,
            }
            try:
                fleetmod.normalize_owner_url(owner_url)
                job = _start_import(
                    workspace, "fleet", "",
                    json.dumps([owner_url.strip(), options], sort_keys=True),
                    _fleet_import_work(workspace, owner_url, options))
            except RequestError as exc:
                return self._send_json({"error": str(exc)}, exc.status)
            except (RepositoryError, ValueError) as exc:
                return self._send_json({"error": str(exc)}, 400)
            return self._send_json(_public_import(job), 202)

        m = re.fullmatch(r"/api/targets/([0-9a-f]{12})/context", path)
        if m:
            if not tstore.get_target(m.group(1), workspace):
                return self._send_json({"error": "no such target"}, 404)
            body = self._read_json()
            allowed = {
                "criticality", "internet_exposed", "reachable",
                "runtime_observed", "system_exposure",
                "mission_impact", "safety_impact", "context_sources",
                "publicly_exposed", "bod2604_applicability",
            }
            try:
                target = tstore.update_target_inputs(
                    m.group(1), workspace_id=workspace,
                    **{key: value for key, value in body.items()
                       if key in allowed})
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            return self._send_json(_public_target(target))

        m = re.fullmatch(r"/api/targets/([0-9a-f]{12})/ssvc-inputs", path)
        if m:
            target = tstore.get_target(m.group(1), workspace)
            if not target:
                return self._send_json({"error": "no such target"}, 404)
            body = self._read_json()
            inputs = body.get("inputs")
            if not isinstance(inputs, list) or len(inputs) > 1000:
                return self._send_json(
                    {"error": "inputs must be a list of at most 1000 items"}, 400)
            overrides = dict(target.get("ssvc_overrides") or {})
            for item in inputs:
                if not isinstance(item, dict):
                    return self._send_json({"error": "invalid SSVC input"}, 400)
                key = item.get("finding_key")
                if not isinstance(key, str) or not key or len(key) > 512:
                    return self._send_json({"error": "invalid finding key"}, 400)
                values = {}
                exploitation = item.get("exploitation", "auto")
                automatable = item.get("automatable", "auto")
                if not isinstance(exploitation, str):
                    return self._send_json(
                        {"error": "invalid Exploitation value"}, 400)
                if not isinstance(automatable, str):
                    return self._send_json(
                        {"error": "invalid Automatable value"}, 400)
                if exploitation != "auto":
                    if exploitation not in {"none", "public_poc", "active"}:
                        return self._send_json(
                            {"error": "invalid Exploitation value"}, 400)
                    values["exploitation"] = exploitation
                if automatable != "auto":
                    if automatable not in {"no", "yes"}:
                        return self._send_json(
                            {"error": "invalid Automatable value"}, 400)
                    values["automatable"] = automatable
                if values:
                    overrides[key] = values
                else:
                    overrides.pop(key, None)
                    overrides.pop(legacy_finding_key(key), None)
            target = tstore.update_target_inputs(
                m.group(1), workspace_id=workspace,
                ssvc_overrides=overrides)
            return self._send_json({"ok": True, "overrides": len(overrides)})

        m = re.fullmatch(r"/api/targets/([0-9a-f]{12})/source", path)
        if m:
            if not tstore.get_target(m.group(1), workspace):
                return self._send_json({"error": "no such target"}, 404)
            body = self._read_json()
            content = body.get("content", "")
            if not content:
                return self._send_json({"error": "empty file"}, 400)
            if not isinstance(content, str):
                return self._send_json({"error": "content must be text"}, 400)
            size = len(content.encode("utf-8"))
            if size > MAX_SOURCE_BYTES:
                return self._send_json(
                    {"error": f"evidence exceeds the {MAX_SOURCE_BYTES} byte limit"},
                    413)
            fmt = _detect_format(content)
            if not fmt:
                return self._send_json(
                    {"error": "unrecognized file — expected Trivy/Grype/OSV "
                              "JSON or a CycloneDX/SPDX SBOM"}, 400)
            try:
                validate_scanner_document(fmt, json.loads(content))
            except ScannerFormatError as exc:
                return self._send_json(
                    {"error": f"invalid {fmt} report: {exc}"}, 400)
            filename = str(body.get("filename") or "evidence.json")[:255]
            try:
                tstore.save_source(
                    m.group(1), content, fmt, workspace,
                    filename=filename, source_kind="upload",
                    provenance={
                        "provider": "upload",
                        "filename": filename,
                        "coverage_status": "provider_reported",
                        "coverage": {
                            "status": (
                                "unknown" if fmt in {"spdx", "cyclonedx"}
                                else "provider_reported"),
                            "reason": (
                                "SBOM component query coverage is evaluated during the run"
                                if fmt in {"spdx", "cyclonedx"} else
                                "Scanner result consumed as supplied; PatchTriage "
                                "cannot verify the scanner invocation's scope"
                            ),
                        },
                    },
                    max_workspace_source_bytes=MAX_SESSION_SOURCE_BYTES,
                )
            except tstore.SourceQuotaError as exc:
                return self._send_json({"error": str(exc)}, 413)
            except KeyError:
                return self._send_json({"error": "no such target"}, 404)
            target = tstore.get_target(m.group(1), workspace) or {}
            return self._send_json({
                "ok": True, "format": fmt, "filename": filename,
                "sha256": target.get("source_sha256", ""), "size": size,
            })

        m = re.fullmatch(r"/api/targets/([0-9a-f]{12})/repository", path)
        if m:
            target = tstore.get_target(m.group(1), workspace)
            if not target:
                return self._send_json({"error": "no such target"}, 404)
            body = self._read_json()
            repository_url = body.get("repository_url")
            if not isinstance(repository_url, str) or not repository_url.strip():
                return self._send_json(
                    {"error": "repository_url is required"}, 400)
            repository_url = repository_url.strip()
            try:
                job = _start_import(
                    workspace, "repository", target["id"], repository_url,
                    _repository_import_work(
                        workspace, target["id"], repository_url,
                        str(target.get("source_sha256") or "")))
            except RequestError as exc:
                return self._send_json({"error": str(exc)}, exc.status)
            return self._send_json(_public_import(job), 202)

        m = re.fullmatch(r"/api/targets/([0-9a-f]{12})/runs", path)
        if m:
            target = tstore.get_target(m.group(1), workspace)
            if not target:
                return self._send_json({"error": "no such target"}, 404)
            if not target.get("source_file"):
                return self._send_json(
                    {"error": "no scan, SBOM, or repository evidence attached"},
                    400)
            body = self._read_json()
            try:
                backend = _validate_backend(str(body.get("backend", "rules")))
            except RequestError as exc:
                return self._send_json({"error": str(exc)}, exc.status)
            job = _start_job(workspace, target["id"], backend)
            return self._send_json(_public_job(job), 202)

        # Backwards-compatible synchronous endpoint for scripts. The GUI uses
        # /runs and polling so reverse-proxy request timeouts do not interrupt
        # a long enrichment or AI assessment.
        m = re.fullmatch(r"/api/targets/([0-9a-f]{12})/run", path)
        if m:
            if os.environ.get(
                    "PATCHTRIAGE_DEPLOYMENT_MODE", "local").lower() == "public":
                return self._send_json({
                    "error": "synchronous runs are disabled in public mode; "
                             "use /runs and poll the returned job",
                }, 410)
            target = tstore.get_target(m.group(1), workspace)
            if not target:
                return self._send_json({"error": "no such target"}, 404)
            if not target.get("source_file"):
                return self._send_json(
                    {"error": "no scan, SBOM, or repository evidence attached"},
                    400)
            body = self._read_json()
            try:
                backend = _validate_backend(str(body.get("backend", "rules")))
            except RequestError as exc:
                return self._send_json({"error": str(exc)}, exc.status)
            if not _RUN_SLOTS.acquire(blocking=False):
                return self._send_json(
                    {"error": "assessment capacity is busy; retry later"}, 429)
            try:
                with _RUN_LOCKS_GUARD:
                    run_lock = _RUN_LOCKS.setdefault(
                        (workspace, target["id"]), threading.Lock())
                with run_lock:
                    summary = run_target(
                        target, backend=backend,
                        use_nvd=True,
                        nvd_api_key=os.environ.get("NVD_API_KEY"),
                        workspace_id=workspace)
            except Exception as exc:  # surface to the UI, don't 500 blindly
                return self._send_json(
                    {"error": _exception_message(exc)}, 400)
            finally:
                _RUN_SLOTS.release()
            return self._send_json(summary)

        return self._send_json({"error": "not found"}, 404)

    def _do_DELETE(self):
        workspace = self._workspace()
        m = re.fullmatch(r"/api/imports/([0-9a-f]{24})",
                         self.path.split("?", 1)[0])
        if m:
            # The worker stops before saving or before the next repository;
            # a provider request already in flight finishes within its own
            # timeout and is then discarded.
            with _JOB_LOCK:
                job = _IMPORTS.get(m.group(1))
                if not job or job["workspace"] != workspace:
                    return self._send_json({"error": "no such import"}, 404)
                if job["state"] in _ACTIVE_STATES:
                    job["cancel_requested"] = True
            return self._send_json(_public_import(job), 202)
        m = re.fullmatch(
            r"/api/targets/([0-9a-f]{12})", self.path.split("?", 1)[0])
        if m:
            with _JOB_LOCK:
                active = any(
                    job["workspace"] == workspace
                    and job["target_id"] == m.group(1)
                    and job["state"] in _ACTIVE_STATES
                    for job in _JOBS.values()
                )
            if active:
                return self._send_json(
                    {"error": "target has an active assessment"}, 409)
            if not tstore.delete_target(m.group(1), workspace):
                return self._send_json({"error": "no such target"}, 404)
            with _RUN_LOCKS_GUARD:
                _RUN_LOCKS.pop((workspace, m.group(1)), None)
            self.send_response(204)
            self._security_headers()
            self.end_headers()
            return
        return self._send_json({"error": "not found"}, 404)


def _require_safe_bind(host: str) -> None:
    """Local mode has no sign-in, so it must not listen on a network by accident.

    The Host check stops browsers, not a client that writes ``Host: localhost``
    itself. Compose publishes the container port on 127.0.0.1 only and says so.
    """
    if (host in continuous.LOOPBACK or _is_public_mode()
            or os.environ.get("PATCHTRIAGE_LOCAL_CONTAINER") == "1"
            or os.environ.get("PATCHTRIAGE_ALLOWED_HOSTS", "").strip()):
        return
    raise SystemExit(
        f"Refusing to listen on {host}: the local console has no sign-in, and "
        "anyone on that network could use your tokens and read your assets.\n"
        "Use the default 127.0.0.1, or set PATCHTRIAGE_LOCAL_CONTAINER=1 in a "
        "container whose port is published on 127.0.0.1 only. A server behind "
        "your own access control sets PATCHTRIAGE_ALLOWED_HOSTS.")


def serve(host: str = "127.0.0.1", port: int = 8765,
          open_browser: bool = True) -> None:
    _require_safe_bind(host)
    httpd = _BoundedHTTPServer((host, port), Handler)
    stop_sweeper = threading.Event()
    continuous.start(host,stop_sweeper)

    def sweep_expired_workspaces() -> None:
        while not stop_sweeper.wait(10 * 60):
            _cleanup_expired_workspaces()

    threading.Thread(target=sweep_expired_workspaces, daemon=True).start()
    url = f"http://{host}:{port}/"
    print(f"PatchTriage console: {url}  (Ctrl-C to stop)")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping…")
    finally:
        continuous.ACTIVE = False
        stop_sweeper.set()
        httpd.server_close()
