# Copyright 2026 everydaynewday
# SPDX-License-Identifier: Apache-2.0
# Single-user MCP server for project memory and worker uploads.
# Modified for Task Relay 0.2.1. See LICENSE and NOTICE for the upstream attribution.
import functools
import hashlib
import io
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime
from pathlib import Path

import anyio
import psycopg
from fastapi import FastAPI, Request, Response
from google.oauth2 import service_account
from google.oauth2.credentials import Credentials as UserCredentials
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseDownload, MediaIoBaseUpload
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

# --- Required secrets/config ---
MCP_SECRET_TOKEN = os.environ["MCP_SECRET_TOKEN"].strip()
if (
    len(MCP_SECRET_TOKEN) < 32
    or not MCP_SECRET_TOKEN.isascii()
    or any(c.isspace() for c in MCP_SECRET_TOKEN)
):
    raise RuntimeError("Configure a random token of at least 32 bytes")
SOURCE_DIGEST = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
STATE_FILE_ID = os.environ["STATE_FILE_ID"].strip()
LOG_FILE_ID = os.environ["LOG_FILE_ID"].strip()
OAUTH = {
    key: os.environ.get(f"GOOGLE_OAUTH_{key.upper()}", "").strip()
    for key in ("client_id", "client_secret", "refresh_token")
}
if any(OAUTH.values()) and not all(OAUTH.values()):
    raise RuntimeError("Set all three GOOGLE_OAUTH_* variables or none")
USE_OAUTH = all(OAUTH.values())
SERVICE_ACCOUNT_INFO = (
    None if USE_OAUTH else json.loads(os.environ["GOOGLE_SERVICE_ACCOUNT_JSON"])
)
if not STATE_FILE_ID or not LOG_FILE_ID or STATE_FILE_ID == LOG_FILE_ID:
    raise RuntimeError("Use two distinct file IDs")
SCOPES = ["https://www.googleapis.com/auth/drive"]
# drive.file only reaches files this OAuth client created or was explicitly given.
OAUTH_SCOPES = ["https://www.googleapis.com/auth/drive.file"]

# --- Security config (fail-closed defaults) ---

PUBLIC_HOST = os.environ.get("PUBLIC_HOST", "").strip()
RENDER_HOST = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip()
ALLOW_LOCALHOST = (
    os.environ.get("MCP_ALLOW_LOCALHOST", "false").lower() == "true" and not RENDER_HOST
)
MAX_CODE_FILE_BYTES = 200000
MAX_BODY_BYTES = int(os.environ.get("MCP_MAX_BODY_BYTES", "1250000"))
if MAX_BODY_BYTES < 6 * MAX_CODE_FILE_BYTES + 16384:
    raise RuntimeError("Set MCP_MAX_BODY_BYTES high enough for escaped code")
RATE_LIMIT_PER_MIN = int(os.environ.get("MCP_RATE_LIMIT_PER_MIN", "600"))


_origin_env = os.environ.get("MCP_ALLOWED_ORIGINS", "").strip()
if _origin_env:
    ALLOWED_ORIGINS = [o.strip() for o in _origin_env.split(",") if o.strip()]
else:
    ALLOWED_ORIGINS = ["https://claude.ai", "https://chatgpt.com", "https://chat.openai.com"]
    if PUBLIC_HOST:
        ALLOWED_ORIGINS.append(f"https://{PUBLIC_HOST}")

_allowed_hosts = [h for h in [PUBLIC_HOST, RENDER_HOST] if h]
if ALLOW_LOCALHOST:
    _allowed_hosts += ["localhost:*", "127.0.0.1:*"]
if not _allowed_hosts:
    raise RuntimeError("Set RENDER_EXTERNAL_HOSTNAME/PUBLIC_HOST or MCP_ALLOW_LOCALHOST=true")


CODE_ROOT_FOLDER_ID = os.environ.get("CODE_ROOT_FOLDER_ID", "").strip()
WORKER_FILE_ID = os.environ.get("WORKER_FILE_ID", "").strip()
BACKUP_FOLDER_ID = os.environ.get("BACKUP_FOLDER_ID", "").strip()
BACKUPS = {
    STATE_FILE_ID: os.environ.get("STATE_BACKUP_FILE_ID", "").strip(),
    LOG_FILE_ID: os.environ.get("LOG_BACKUP_FILE_ID", "").strip(),
}
LOCK_DATABASE_URL = os.environ.get("LOCK_DATABASE_URL", "").strip()
WRITE_MODE = os.getenv("WRITE_MODE", "postgres" if LOCK_DATABASE_URL else "single").strip().lower()
if CODE_ROOT_FOLDER_ID and WORKER_FILE_ID:
    raise RuntimeError("Choose either a code root folder or a worker file")
if any(BACKUPS.values()) and (not all(BACKUPS.values()) or BACKUP_FOLDER_ID):
    raise RuntimeError("Use two backup files or one backup folder")
_ids = [
    x
    for x in (
        STATE_FILE_ID,
        LOG_FILE_ID,
        WORKER_FILE_ID,
        CODE_ROOT_FOLDER_ID,
        BACKUP_FOLDER_ID,
        *BACKUPS.values(),
    )
    if x
]
if len(set(_ids)) != len(_ids):
    raise RuntimeError("File and folder IDs must be distinct")
MAX_STORE_BYTES = 16 * 1024 * 1024


VALID_SECTIONS = [
    "Current Architecture & Stack",
    "Active Module Status",
    "Locked Decisions",
    "Active Blockers & Next Steps",
]
MAX_NAME = 80
MAX_CHANGES = 600
MAX_NEXT = 300
MAX_SECTION = 3000

MAX_CODE_FILENAME = 120
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")

DEFAULT_STATE_TEMPLATE = (
    "# Project Hot State\n\n"
    + "\n\n".join(f"## {name}\n- Not yet populated." for name in VALID_SECTIONS)
    + "\n"
)

_MCP_PATH_TOKEN_RE = re.compile(r"(/mcp/)[^/\s?\"']+")
_AUTH_RE = re.compile(
    r"""(?i)(authorization|x-mcp-secret|x-api-key)["']?\s*[:=]\s*["']?(?:bearer\s+)?[^\s,"']+"""
)
_BEARER = re.compile(r"(?i)\bbearer\s+\S+")


def _redact(value):
    if isinstance(value, str):
        value = _MCP_PATH_TOKEN_RE.sub(r"\1<REDACTED>", value)
        value = re.sub(r"([?&]token=)[^&\s\"']+", r"\1<REDACTED>", value)
        value = _AUTH_RE.sub(r"\1=<REDACTED>", value)
        value = _BEARER.sub("Bearer <REDACTED>", value)
        if MCP_SECRET_TOKEN and MCP_SECRET_TOKEN in value:
            value = value.replace(MCP_SECRET_TOKEN, "<REDACTED>")
    return value


class _RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # Keep the argument shape: uvicorn's access formatter unpacks record.args.
        if isinstance(record.args, tuple) and record.args:
            record.msg = _redact(record.msg)
            record.args = tuple(_redact(a) for a in record.args)
        else:
            record.msg = _redact(record.getMessage())
            record.args = ()
        return True


for _logger_name in ("uvicorn", "uvicorn.access", "uvicorn.error"):
    _logger = logging.getLogger(_logger_name)
    if not any(isinstance(f, _RedactFilter) for f in _logger.filters):
        _logger.addFilter(_RedactFilter())

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'",
}

_rate_lock = threading.Lock()

_rate_buckets = OrderedDict()
_success = [0, 0.0]


def _rate_ok(client_ip: str, authenticated: bool = False) -> bool:
    now = time.monotonic()
    with _rate_lock:
        if authenticated:
            if now - _success[1] >= 60:
                _success[:] = [0, now]
            _success[0] += 1
            return _success[0] <= RATE_LIMIT_PER_MIN
        count, start = _rate_buckets.pop(client_ip, (0, now))
        if now - start >= 60:
            count, start = 0, now
        _rate_buckets[client_ip] = (count + 1, start)
        if len(_rate_buckets) > 2048:
            _rate_buckets.popitem(last=False)
        return count < 30


@contextmanager
def _writer():
    # The surrounding _in_thread lock protects a single process only.
    if WRITE_MODE == "postgres":
        if not LOCK_DATABASE_URL:
            raise RuntimeError("PostgreSQL mode needs LOCK_DATABASE_URL")
        with psycopg.connect(LOCK_DATABASE_URL, connect_timeout=5) as conn:
            conn.execute("SET LOCAL lock_timeout = '12s'")
            conn.execute("SELECT pg_advisory_xact_lock(1751506824, 1)")
            yield
    elif (
        WRITE_MODE == "single"
        and not LOCK_DATABASE_URL
        and os.getenv("WEB_CONCURRENCY", "1") == "1"
    ):
        yield
    else:
        raise RuntimeError(
            "Choose one worker without a database, or use postgres mode across all replicas"
        )


def _entries(text):
    # Never include legacy machine-generated entries in the human prompt.
    human = []
    for entry in re.split(r"(?m)^---[ \t]*\r?$", text):
        # Hide an entry only when it carries both worker signatures.
        worker = re.search(r"(?m)^Module:[ \t]*task_[\w-]+:", entry) and re.search(
            r"(?m)^Exact Changes/Outputs:[ \t]*\[run=", entry
        )
        if not entry.strip() or worker:
            continue
        human.append(
            re.sub(
                r"(?m)^(Date: [^\r\n]+?) \[id=[\w-]+ digest=[0-9a-f]{64}\]\r?$",
                r"\1",
                entry.strip(),
            )
        )
    return human


def get_drive_service():
    if USE_OAUTH:
        creds = UserCredentials(
            token=None,
            token_uri="https://oauth2.googleapis.com/token",
            scopes=OAUTH_SCOPES,
            **OAUTH,
        )
        return build("drive", "v3", credentials=creds, cache_discovery=False)
    creds = service_account.Credentials.from_service_account_info(
        SERVICE_ACCOUNT_INFO, scopes=SCOPES
    )
    return build("drive", "v3", credentials=creds, cache_discovery=False)


def _read_drive_file(service, file_id: str) -> str:
    request = service.files().get_media(fileId=file_id, supportsAllDrives=True)
    buffer = io.BytesIO()
    downloader = MediaIoBaseDownload(buffer, request)
    done = False
    while not done:
        _, done = downloader.next_chunk()
    return buffer.getvalue().decode("utf-8")


def _meta(service, file_id):
    return (
        service.files()
        .get(fileId=file_id, fields="version,headRevisionId", supportsAllDrives=True)
        .execute()
    )


def _snapshot(service, file_id):
    meta = _meta(service, file_id)
    return _read_drive_file(service, file_id), meta


def _replace_file(service, file_id, content, meta, mime):
    # Fail rather than clobber a file that changed between read and write.
    if (
        not meta.get("headRevisionId")
        or _meta(service, file_id).get("headRevisionId") != meta["headRevisionId"]
    ):
        raise RuntimeError("Drive changed during update. Review and retry.")
    media = MediaIoBaseUpload(io.BytesIO(content.encode()), mimetype=mime, resumable=False)
    service.files().update(fileId=file_id, media_body=media, supportsAllDrives=True).execute()


def _write_drive_file(service, file_id: str, content: str, meta: dict) -> None:
    files = service.files()
    if _meta(service, file_id).get("headRevisionId") != meta.get("headRevisionId"):
        raise RuntimeError("Drive changed before backup. Review and retry.")
    if BACKUP_FOLDER_ID:
        folder, _ = _root(service, BACKUP_FOLDER_ID)
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
        label = "state" if file_id == STATE_FILE_ID else "log"
        files.copy(
            fileId=file_id,
            body={"name": f"{stamp}-{label}.md", "parents": [folder]},
            fields="id",
            supportsAllDrives=True,
        ).execute()
    elif BACKUPS.get(file_id):
        backup = BACKUPS[file_id]
        prior = _read_drive_file(service, file_id)
        revision = _meta(service, backup)
        _replace_file(service, backup, prior, revision, "text/markdown")
    # Ordinary Drive revision history applies in every mode. Do not pin or delete any revision.
    _replace_file(service, file_id, content, meta, "text/markdown")


def _one_line(field: str, value: str, limit: int) -> str:
    text = " ".join(value.split())
    if not text:
        raise ValueError(f"{field} is empty.")
    if len(text) > limit:
        raise ValueError(f"{field} is {len(text)} characters; limit is {limit}. Shorten it.")
    return text


def _check_section(name: str, body: str) -> str:
    if name not in VALID_SECTIONS:
        raise ValueError(f"Invalid section '{name}'. Valid options: {VALID_SECTIONS}")
    body = body.strip()
    if not body:
        raise ValueError(f"Content for '{name}' is empty.")
    if len(body) > MAX_SECTION:
        raise ValueError(
            f"'{name}' is {len(body)} characters; limit is {MAX_SECTION}. Summarise it."
        )
    for line in body.splitlines():
        if line.strip() and not line.lstrip().startswith("- "):
            raise ValueError(f"'{name}' must contain only '- ' bullets, not raw text or JSON.")
    return body


def _replace_section(markdown_text: str, section_name: str, new_body: str) -> str:
    if not markdown_text.strip():
        markdown_text = DEFAULT_STATE_TEMPLATE
    pattern = re.compile(
        rf"(^## {re.escape(section_name)}[ \t\r]*\n)(.*?)(?=^## |\Z)",
        flags=re.MULTILINE | re.DOTALL,
    )
    if pattern.search(markdown_text):
        return (
            pattern.sub(lambda m: f"{m.group(1)}{new_body}\n\n", markdown_text, count=1).strip()
            + "\n"
        )
    return markdown_text.rstrip() + f"\n\n## {section_name}\n{new_body}\n"


def _write_sections(service, sections: dict[str, str]) -> None:
    old, meta = _snapshot(service, STATE_FILE_ID)
    state = old
    for name, body in sections.items():
        state = _replace_section(state, name, body)
    if state != old:
        _write_drive_file(service, STATE_FILE_ID, state, meta)


def _matches_secret(candidate: str, expected: str) -> bool:
    if not candidate or not expected:
        return False
    return secrets.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


mcp = FastMCP(
    "ProjectContextBridge",
    json_response=True,
    stateless_http=True,
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=_allowed_hosts,
        allowed_origins=ALLOWED_ORIGINS,
    ),
)

# One Drive operation at a time, so read-modify-write cycles cannot overlap
_DRIVE_LOCK = threading.Lock()


def _in_thread(func):
    @functools.wraps(func)
    async def wrapper(*args, **kwargs):
        def locked():
            with _DRIVE_LOCK:
                if func.__name__ in {"update_state", "commit_chat_endpoint"}:
                    with _writer():
                        return func(*args, **kwargs)
                return func(*args, **kwargs)

        return await anyio.to_thread.run_sync(locked)

    return wrapper


@mcp.tool()
@_in_thread
def get_project_brief() -> str:
    """Load PROJECT_STATE.md (Hot State) plus only the last 5 entries from SESSION_LOG.md."""
    service = get_drive_service()
    state_text = _read_drive_file(service, STATE_FILE_ID).strip()
    if not state_text:
        state_text = DEFAULT_STATE_TEMPLATE.strip()
    log_text = _read_drive_file(service, LOG_FILE_ID).strip()
    entries = _entries(log_text)
    recent_entries = entries[-5:] if entries else ["No sessions logged yet."]
    return (
        "=== HOT STATE (PROJECT_STATE.md) ===\n"
        f"{state_text}\n\n"
        "=== RECENT SESSIONS (Last 5 from SESSION_LOG.md) ===\n" + "\n---\n".join(recent_entries)
    )


@mcp.tool()
@_in_thread
def update_state(sections: dict[str, str]) -> str:
    """Fix or tidy PROJECT_STATE.md WITHOUT adding a session log entry."""
    if not sections:
        raise ValueError("No sections given.")
    checked = {name: _check_section(name, body) for name, body in sections.items()}
    _write_sections(get_drive_service(), checked)
    return f"Updated {', '.join(checked)} in PROJECT_STATE.md. No log entry added."


@mcp.tool()
@_in_thread
def commit_chat_endpoint(
    teammate: str,
    module: str,
    exact_changes: str,
    next_step: str,
    state_section: str = "",
    updated_section_content: str = "",
    request_id: str = "",
) -> str:
    """Log the end of a work session: one 5-line entry in SESSION_LOG.md, optionally updating one PROJECT_STATE.md section."""
    teammate = _one_line("teammate", teammate, MAX_NAME)
    module = _one_line("module", module, MAX_NAME)
    exact_changes = _one_line("exact_changes", exact_changes, MAX_CHANGES)
    next_step = _one_line("next_step", next_step, MAX_NEXT)

    state_section = state_section.strip()
    sections = {}
    if state_section or updated_section_content.strip():
        sections[state_section] = _check_section(state_section, updated_section_content)

    service = get_drive_service()
    fingerprint = hashlib.sha256(
        json.dumps([teammate, module, exact_changes, next_step, sections], sort_keys=True).encode()
    ).hexdigest()
    if request_id and not SAFE_SEGMENT_RE.fullmatch(request_id):
        raise ValueError("Invalid request ID")
    key = request_id or fingerprint
    marker = f"[id={key} digest={fingerprint}]"
    current_log, meta = _snapshot(service, LOG_FILE_ID)
    saved = re.search(
        rf"(?m)^Date: [^\r\n]+ (\[id={re.escape(key)} digest=[0-9a-f]{{64}}\])\r?$", current_log
    )
    if saved:
        if marker != saved.group(1):
            raise ValueError("Request ID already used")
        return "Already committed"
    current_log = current_log.rstrip()
    today = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    log_entry = (
        f"Date: {today} {marker}\n"
        f"Teammate: {teammate}\n"
        f"Module: {module}\n"
        f"Exact Changes/Outputs: {exact_changes}\n"
        f"Next Step: {next_step}"
    )
    new_log = f"{current_log}\n---\n{log_entry}\n" if current_log else f"{log_entry}\n"

    state_msg = "No Hot State section modified."
    if sections:
        _write_sections(service, sections)
        state_msg = f"Updated '{state_section}' in PROJECT_STATE.md."
    _write_drive_file(service, LOG_FILE_ID, new_log, meta)
    return f"Committed session for {teammate} ({module}) to SESSION_LOG.md. {state_msg}"


@mcp.tool()
@_in_thread
def search_history(query: str, max_results: int = 10) -> str:
    """Search SESSION_LOG.md by keyword or module on demand without loading the entire archive."""
    service = get_drive_service()
    log_text = _read_drive_file(service, LOG_FILE_ID).strip()
    if not log_text:
        return "SESSION_LOG.md is empty."
    q = query.strip().lower()
    entries = _entries(log_text)
    matches = [e for e in entries if q in e.lower()]
    if not matches:
        return f"No past sessions matched '{query}'."
    selected = matches[-max(1, min(max_results, 50)) :]
    return (
        f"Found {len(matches)} matching session(s) (showing latest {len(selected)}):\n\n"
        + "\n---\n".join(selected)
    )


# Artifacts are isolated from human memory in either storage mode.
FOLDER = "application/vnd.google-apps.folder"


def _safe_segment(value: str, field: str) -> str:
    if not SAFE_SEGMENT_RE.fullmatch(value):
        raise ValueError(f"Invalid {field}")
    return value


def _safe_filename(value: str) -> str:
    if (
        not SAFE_FILENAME_RE.fullmatch(value)
        or len(value) > MAX_CODE_FILENAME
        or value in (".", "..", "_result.json")
    ):
        raise ValueError("Invalid filename")
    return value


def _root(service, folder_id=CODE_ROOT_FOLDER_ID):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{10,200}", folder_id):
        raise RuntimeError("Configure a Drive folder ID")
    meta = (
        service.files()
        .get(
            fileId=folder_id,
            supportsAllDrives=True,
            fields="id,driveId,mimeType,trashed,capabilities(canAddChildren)",
        )
        .execute()
    )
    if (
        # A service account cannot own new files, so it still needs a Shared Drive.
        not (USE_OAUTH or meta.get("driveId"))
        or meta.get("trashed")
        or meta.get("mimeType") != FOLDER
        or not meta.get("capabilities", {}).get("canAddChildren")
    ):
        raise RuntimeError("Expected a writable Drive folder")
    return folder_id, meta.get("driveId")


def _children(service, parent, drive, name=""):
    query = f"'{parent}' in parents and trashed=false"
    if name:
        query += f" and name='{name}'"
    scope = {"corpora": "drive", "driveId": drive} if drive else {}
    token = None
    while True:
        page = (
            service.files()
            .list(
                q=query,
                pageSize=1000,
                pageToken=token,
                supportsAllDrives=True,
                includeItemsFromAllDrives=True,
                **scope,
                fields="nextPageToken,incompleteSearch,files(id,name,mimeType,size)",
            )
            .execute()
        )
        if page.get("incompleteSearch"):
            raise RuntimeError("Drive returned incomplete results")
        yield from page.get("files", [])
        token = page.get("nextPageToken")
        if not token:
            break


def _worker_store(service):
    text, meta = _snapshot(service, WORKER_FILE_ID)
    if len(text.encode()) > MAX_STORE_BYTES:
        raise RuntimeError("Worker file exceeds 16 MiB. Archive it before continuing.")
    obj = json.loads(text.lstrip("\ufeff").strip() or "{}")
    if obj == {}:
        obj = {"format": "task-relay-1", "files": {}}
    if (
        not isinstance(obj, dict)
        or obj.get("format") != "task-relay-1"
        or not isinstance(obj.get("files"), dict)
    ):
        raise ValueError("Use a dedicated worker JSON file initialized to {}")
    for key, content in obj["files"].items():
        parts = key.split("/")
        if (
            len(parts) != 4
            or not all(SAFE_SEGMENT_RE.fullmatch(x) for x in parts[:3])
            or not SAFE_FILENAME_RE.fullmatch(parts[3])
            or not isinstance(content, str)
        ):
            raise ValueError("Invalid worker file. Review before saving.")
    return obj, meta


def _save(service, parts, name, data):
    if WORKER_FILE_ID:
        obj, meta = _worker_store(service)
        key = "/".join([*parts, name])
        if key in obj["files"]:
            if obj["files"][key] != data:
                raise ValueError("Run file already exists with different content")
            return "Already saved"
        obj["files"][key] = data
        encoded = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        if len(encoded.encode()) > MAX_STORE_BYTES:
            raise RuntimeError(
                "Worker file would exceed 16 MiB. Archive it and configure a new file."
            )
        _replace_file(service, WORKER_FILE_ID, encoded, meta, "application/json")
        return "Saved"
    parent, drive = _root(service)
    for part in parts:
        matches = list(_children(service, parent, drive, part))
        if not matches:
            parent = (
                service.files()
                .create(
                    body={"name": part, "mimeType": FOLDER, "parents": [parent]},
                    fields="id",
                    supportsAllDrives=True,
                )
                .execute()["id"]
            )
        elif len(matches) == 1 and matches[0]["mimeType"] == FOLDER:
            parent = matches[0]["id"]
        else:
            raise ValueError("Ambiguous folder")
    matches = list(_children(service, parent, drive, name))
    if matches:
        if (
            len(matches) != 1
            or matches[0]["mimeType"] == FOLDER
            or _read_drive_file(service, matches[0]["id"]) != data
        ):
            raise ValueError("Run file already exists with different content")
        return "Already saved"
    media = MediaIoBaseUpload(io.BytesIO(data.encode()), mimetype="text/plain", resumable=False)
    service.files().create(
        body={"name": name, "parents": [parent]},
        media_body=media,
        fields="id",
        supportsAllDrives=True,
    ).execute()
    return "Saved"


@mcp.tool()
@_in_thread
def save_code_artifact(
    filename: str, content: str, project: str, task_id: str, instance_label: str
) -> str:
    """Save an immutable code file outside project memory. Use the run ID as instance_label."""
    filename = _safe_filename(filename)
    parts = [_safe_segment(x, "path") for x in (project, task_id, instance_label)]
    if len(content.encode()) > MAX_CODE_FILE_BYTES:
        raise ValueError("File exceeds byte limit")
    with _writer():
        return _save(get_drive_service(), parts, filename, content)


@mcp.tool()
@_in_thread
def save_worker_result(
    project: str, task_id: str, run_id: str, status: str, file_count: int
) -> str:
    """Record a run receipt outside project memory. Does not append to human session history."""
    parts = [_safe_segment(x, "path") for x in (project, task_id, run_id)]
    if status not in {"DONE", "FAILED", "BLOCKED"} or not 0 <= file_count <= 20:
        raise ValueError("Invalid receipt")
    with _writer():
        return _save(
            get_drive_service(),
            parts,
            "_result.json",
            json.dumps({"status": status, "files": file_count}, sort_keys=True),
        )


@mcp.tool()
@_in_thread
def list_code_artifacts(project: str = "", task_id: str = "", instance_label: str = "") -> str:
    """List generated code under the pinned root. Filter by project, task or run ID."""
    filters = [_safe_segment(x, "filter") if x else "" for x in (project, task_id, instance_label)]
    service = get_drive_service()
    if WORKER_FILE_ID:
        obj, _ = _worker_store(service)
        lines = []
        for key, value in sorted(obj["files"].items()):
            path = key.split("/")
            if path[-1] != "_result.json" and all(
                not expected or x == expected for x, expected in zip(path[:3], filters)
            ):
                lines.append(f"{key} ({len(value.encode())} bytes)")
        return "\n".join(lines) or "No code artifacts found."
    root, drive = _root(service)

    def walk(parent, parts):
        depth = len(parts)
        for item in _children(service, parent, drive, filters[depth] if depth < 3 else ""):
            name = item["name"]
            if depth < 3 and item["mimeType"] == FOLDER and SAFE_SEGMENT_RE.fullmatch(name):
                yield from walk(item["id"], parts + [name])
            elif (
                depth == 3
                and item["mimeType"] != FOLDER
                and name != "_result.json"
                and SAFE_FILENAME_RE.fullmatch(name)
                and not item["mimeType"].startswith("application/vnd.google-apps.")
            ):
                yield (
                    "/".join(parts + [name])
                    + f" ({item.get('size', '?')} bytes) https://drive.google.com/file/d/{item['id']}/view"
                )

    return "\n".join(walk(root, [])) or "No code artifacts found."


@mcp.tool()
def deployment_info() -> dict:
    """Identify this running source file and the Render revision without exposing configuration."""
    return {
        "commit": os.environ.get("RENDER_GIT_COMMIT", "unknown"),
        "server_sha256": SOURCE_DIGEST,
    }


@mcp.tool()
@_in_thread
def check_storage() -> dict:
    """Exercise the configured lock and inspect Drive metadata. Does not perform a write."""
    with _writer():
        return _check_storage(get_drive_service())


def _check_storage(service):
    for file_id in filter(None, (STATE_FILE_ID, LOG_FILE_ID, *BACKUPS.values(), WORKER_FILE_ID)):
        meta = (
            service.files()
            .get(
                fileId=file_id,
                fields="mimeType,trashed,headRevisionId,capabilities(canEdit,canModifyContent,canDownload,canCopy)",
                supportsAllDrives=True,
            )
            .execute()
        )
        if (
            meta.get("trashed")
            or not meta.get("headRevisionId")
            or not all(
                meta.get("capabilities", {}).get(k)
                for k in ("canEdit", "canModifyContent", "canDownload")
            )
            or (BACKUP_FOLDER_ID and file_id in BACKUPS and not meta["capabilities"].get("canCopy"))
            or meta["mimeType"].startswith("application/vnd.google-apps.")
        ):
            raise RuntimeError("Expected downloadable and editable plain files")
        if file_id != WORKER_FILE_ID:
            _read_drive_file(service, file_id)
    if BACKUP_FOLDER_ID:
        _root(service, BACKUP_FOLDER_ID)
    if WORKER_FILE_ID:
        _worker_store(service)
    if CODE_ROOT_FOLDER_ID:
        _root(service)
    return {
        "lock_checked": True,
        "mode": WRITE_MODE,
        "memory_readable": True,
        "backups": "dated"
        if BACKUP_FOLDER_ID
        else "previous"
        if all(BACKUPS.values())
        else "drive_revisions_only",
        "auth": "oauth" if USE_OAUTH else "service_account",
        "workers": "drive_folder"
        if CODE_ROOT_FOLDER_ID
        else "owner_file"
        if WORKER_FILE_ID
        else "disabled",
        "write_tested": False,
    }


mcp_app = mcp.streamable_http_app()


@asynccontextmanager
async def lifespan(_: FastAPI):
    async with mcp.session_manager.run():
        yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


class BodyLimit:
    """Count the bytes actually received, so chunked requests are capped too."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        body, more = bytearray(), True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > MAX_BODY_BYTES:
                return await Response("Payload Too Large", status_code=413)(scope, receive, send)
        sent = False

        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)


app.add_middleware(BodyLimit)


@app.middleware("http")
async def verify_mcp_secret(request: Request, call_next):
    path = request.scope["path"].rstrip("/") or "/"
    host = request.headers.get("host", "").lower()
    if host not in (PUBLIC_HOST, RENDER_HOST) and not (
        ALLOW_LOCALHOST and re.fullmatch(r"(?:127\.0\.0\.1|localhost)(?::\d+)?", host)
    ):
        return Response("Invalid host", status_code=421)
    if (
        not host
        or request.headers.get("origin") is not None
        and request.headers["origin"] not in ALLOWED_ORIGINS
    ):
        return Response("Forbidden", status_code=403)
    client_ip = request.client.host if request.client else "unknown"

    # The token may arrive in the URL (/mcp/<token> or ?token=) as well as in a header.
    url_token = request.query_params.get("token", "")
    if path.startswith("/mcp/"):
        url_token = path[len("/mcp/") :]
        path = "/mcp"
        request.scope["path"] = "/mcp"
        request.scope["raw_path"] = b"/mcp"

    response = None
    if path == "/health" and request.method in ("GET", "HEAD"):
        response = None  # allow health monitor through
    elif path == "/mcp":
        auth_header = request.headers.get("Authorization", "")
        custom_header = request.headers.get("X-MCP-Secret", "")
        api_key_header = request.headers.get("X-API-Key", "")
        valid_bearer = f"Bearer {MCP_SECRET_TOKEN}"
        if not (
            _matches_secret(auth_header, valid_bearer)
            or _matches_secret(auth_header, MCP_SECRET_TOKEN)
            or _matches_secret(custom_header, MCP_SECRET_TOKEN)
            or _matches_secret(api_key_header, MCP_SECRET_TOKEN)
            or _matches_secret(url_token, MCP_SECRET_TOKEN)
        ):
            response = Response(content="Unauthorized", status_code=401)

    else:
        response = Response("Not Found", status_code=404)

    if path == "/mcp" and not _rate_ok(client_ip, response is None):
        response = Response("Too Many Requests", status_code=429, headers={"Retry-After": "60"})

    if response is None:
        response = await call_next(request)

    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    return response


@app.api_route("/health", methods=["GET", "HEAD"])
async def health_check():
    return {"status": "ok", "check": "liveness"}


app.mount("/", mcp_app)
