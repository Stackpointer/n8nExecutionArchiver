"""n8n execution exporter; credential-filtered archives and verified source cleanup."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from itertools import islice

from control import ScanRequests, start_control
from redaction import redact_file, RedactionError, REDACTION_VERSION
from pathlib import Path
from urllib.parse import quote

LOG = logging.getLogger("archiver")
TERMINAL = {"success", "error", "crashed", "canceled", "cancelled", "failed", "aborted"}
ACTIVE = {"new", "running", "waiting", "pending", "queued"}
DRIVE_FIELDS = "id,name,size,md5Checksum,appProperties,trashed,parents"
SCOPE = ["https://www.googleapis.com/auth/drive.file"]


class Unavailable(Exception):
    """Execution is no longer available from the source."""


class NotReady(Exception):
    """Execution may still complete or its full data may not yet be accessible."""


class DeferredDownload(Exception):
    """Full response was deliberately not requested; avoid a source heap failure."""
    def __init__(self, reason, size=None):
        super().__init__(reason)
        self.size = size


def now() -> float:
    return time.time()


def clean(value: str, maximum: int = 100) -> str:
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(value)).strip(" .")[:maximum] or "unknown"


def terminal(record: dict) -> bool:
    status = str(record.get("status") or "").lower()
    if status in ACTIVE:
        return False
    return status in TERMINAL or bool(record.get("stoppedAt")) or record.get("finished") is True


def stamp(record: dict) -> tuple[str, str]:
    dt = datetime.fromisoformat(str(record.get("startedAt") or record.get("stoppedAt") or
                                    datetime.now(timezone.utc).isoformat()).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d_%H-%M-%S"), dt.strftime("%Y-%m")


def hashes(path: Path) -> tuple[int, str]:
    checksum = hashlib.md5(usedforsecurity=False)
    size = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            size += len(chunk)
            checksum.update(chunk)
    return size, checksum.hexdigest()


class Store:
    def __init__(self, path: Path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, workflow_id TEXT NOT NULL, started TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
            retry_at REAL NOT NULL DEFAULT 0, name TEXT, month TEXT, path TEXT,
            size INTEGER, checksum TEXT, drive_id TEXT, reason TEXT
        );
        CREATE INDEX IF NOT EXISTS jobs_queue ON jobs(status,retry_at,started);
        CREATE TABLE IF NOT EXISTS folders (key TEXT PRIMARY KEY, id TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        # Legacy uploaded rows are deliberately ineligible for cleanup.
        columns = {r[1] for r in self.db.execute("PRAGMA table_info(jobs)")}
        for name, definition in {
            "archive_complete": "INTEGER NOT NULL DEFAULT 0",
            "source_stopped": "TEXT", "source_json_size": "INTEGER",
            "drive_parent": "TEXT", "purge_state": "TEXT NOT NULL DEFAULT 'unverified'",
            "purge_retry_at": "REAL NOT NULL DEFAULT 0", "purge_attempts": "INTEGER NOT NULL DEFAULT 0",
            "purged_at": "REAL", "purge_reason": "TEXT",
            "repair_size": "INTEGER", "repair_checksum": "TEXT",
            "redaction_version": "INTEGER NOT NULL DEFAULT 0",
            "redacted": "INTEGER NOT NULL DEFAULT 0"
        }.items():
            if name not in columns:
                self.db.execute(f"ALTER TABLE jobs ADD COLUMN {name} {definition}")
        self.db.commit()

    def queue_purge(self, limit, allow, deny):
        eligible = sorted(allow - deny)
        if not eligible:
            return []
        marks = ",".join("?" for _ in eligible)
        return list(self.db.execute("SELECT * FROM jobs WHERE status='uploaded' AND archive_complete=1 "
                                    "AND redaction_version=1 AND redacted=0 AND purge_state IN ('eligible','deleting') AND purge_retry_at<=? "
                                    f"AND workflow_id IN ({marks}) ORDER BY started,id LIMIT ?",
                                    (now(), *eligible, limit)))

    def request_repair(self, eid, allow, deny):
        row = self.db.execute("SELECT * FROM jobs WHERE id=?", (eid,)).fetchone()
        if not row or row["workflow_id"] not in allow - deny:
            raise ValueError("Repair execution is not in this archive whitelist")
        if row["status"] != "uploaded" or row["archive_complete"] or not row["drive_id"] or not row["checksum"]:
            raise ValueError("Repair requires a legacy uploaded execution with verified identity")
        if row["size"] is None or row["size"] > 5 * 1024 * 1024:
            raise ValueError("Repair only supports small legacy truncated placeholders")
        self.update(eid, status="pending", retry_at=0, attempts=0,
                    repair_size=row["size"], repair_checksum=row["checksum"], reason="repair requested")

    def retry_deferred(self, eid, allow, deny):
        row = self.db.execute("SELECT * FROM jobs WHERE id=?", (eid,)).fetchone()
        if not row or row["workflow_id"] not in allow - deny or row["status"] != "deferred":
            raise ValueError("Retry requires a deferred execution in this archive whitelist")
        self.update(eid, status="pending", retry_at=0, attempts=0, reason="deferred retry requested")

    def bind_instance(self, namespace: str):
        old = self.db.execute("SELECT value FROM settings WHERE key='namespace'").fetchone()
        if old and old[0] != namespace:
            raise ValueError("Archive namespace changed; use a different state directory.")
        self.db.execute("INSERT OR IGNORE INTO settings VALUES ('namespace',?)", (namespace,))
        self.db.commit()

    def discover(self, records: list[dict], allow: set[str], deny: set[str]) -> int:
        before = self.db.total_changes
        for r in records:
            wid = str(r.get("workflowId") or "")
            eid = str(r.get("id") or "")
            if not wid or not eid or not terminal(r) or wid not in allow or wid in deny:
                continue
            self.db.execute("INSERT OR IGNORE INTO jobs(id,workflow_id,started) VALUES(?,?,?)",
                            (eid, wid, str(r.get("startedAt") or r.get("stoppedAt") or "")))
        self.db.commit()
        return self.db.total_changes - before

    def queue(self, status: str, limit: int, allow: set[str], deny: set[str], newest_first=False):
        eligible = sorted(allow - deny)
        if not eligible:
            return []
        marks = ",".join("?" for _ in eligible)
        order = "started DESC,id DESC" if newest_first else "started,id"
        return list(self.db.execute("SELECT * FROM jobs WHERE status=? AND retry_at<=? "
                                    f"AND workflow_id IN ({marks}) ORDER BY {order} LIMIT ?",
                                    (status, now(), *eligible, limit)))

    def update(self, eid: str, **fields):
        self.db.execute("UPDATE jobs SET " + ",".join(k + "=?" for k in fields) + " WHERE id=?",
                        (*fields.values(), eid))
        self.db.commit()

    def fail(self, row, reason: str, permanent=False):
        attempts = row["attempts"] + 1
        self.update(row["id"], attempts=attempts, reason=reason,
                    retry_at=now() + min(3600, 15 * (2 ** min(attempts, 8))),
                    status="missing" if permanent else row["status"])

    def counts(self, allow=None, deny=None):
        if allow is None:
            return dict(self.db.execute("SELECT status,count(*) FROM jobs GROUP BY status"))
        eligible = sorted(allow - (deny or set()))
        if not eligible:
            return {}
        marks = ",".join("?" for _ in eligible)
        return dict(self.db.execute(f"SELECT status,count(*) FROM jobs WHERE workflow_id IN ({marks}) GROUP BY status", eligible))

    def folder(self, key: str):
        row = self.db.execute("SELECT id FROM folders WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def save_folder(self, key, fid):
        self.db.execute("INSERT OR REPLACE INTO folders VALUES(?,?)", (key, fid))
        self.db.commit()


class N8n:
    def __init__(self, base: str, api_key: str, max_api_bytes: int = 100 * 1024 ** 2):
        self.max_api_bytes = max_api_bytes
        if type(max_api_bytes) is not int or max_api_bytes <= 0:
            raise ValueError("Invalid execution API size limit")
        import requests
        self.session = requests.Session()
        self.session.headers.update({"X-N8N-API-KEY": api_key, "Accept": "application/json"})
        self.base = base.rstrip("/")
        if not self.base.endswith("/api/v1"):
            self.base += "/api/v1"

    def get(self, endpoint, **kwargs):
        # No redirects: never forward the API key to another host.
        response = self.session.get(self.base + endpoint, timeout=(10, 180),
                                    allow_redirects=False, **kwargs)
        if response.status_code == 404:
            response.close()
            raise Unavailable("n8n HTTP 404")
        if response.status_code != 200:
            code = response.status_code
            response.close()
            raise RuntimeError(f"n8n HTTP {code}")
        return response

    def metadata(self, eid):
        with self.get("/executions/" + quote(eid, safe=""), params={"includeData": "false"}) as response:
            return response.json()

    def delete_execution(self, eid):
        # Never delete by workflow, status or date. No redirect, no blind HTTP retry.
        with self.session.delete(self.base + "/executions/" + quote(eid, safe=""),
                                 timeout=(10, 180), allow_redirects=False) as response:
            if response.status_code == 404:
                return False
            if response.status_code not in (200, 204):
                raise RuntimeError(f"n8n HTTP {response.status_code}")
            return True

    def pages(self, max_pages: int, workflow_id: str | None = None):
        cursor = None
        seen = set()
        for _ in range(max_pages):
            params = {"limit": 250, "includeData": "false"}
            if workflow_id:
                params["workflowId"] = workflow_id
            if cursor:
                params["cursor"] = cursor
            with self.get("/executions", params=params) as response:
                page = response.json()
            if not isinstance(page.get("data"), list):
                raise ValueError("n8n execution list missing data array")
            yield page["data"]
            cursor = page.get("nextCursor")
            if not cursor:
                return
            if cursor in seen:
                raise RuntimeError("n8n returned repeated pagination cursor")
            seen.add(cursor)
        raise RuntimeError("MAX_SCAN_PAGES reached; increase to cover all retained executions")

    def download(self, eid: str, file: Path, remaining: int):
        # n8n materializes its JSON before the client can stream it. A large response
        # can exhaust the n8n process heap; checking the client spool limit is too late.
        meta = self.metadata(eid)
        if not isinstance(meta, dict) or str(meta.get("id")) != str(eid):
            raise NotReady("Execution metadata identity mismatch")
        if not terminal(meta):
            raise NotReady("Execution is not terminal")
        size = meta.get("jsonSizeBytes")
        if type(size) is not int or size <= 0:
            raise DeferredDownload("API_SIZE_UNKNOWN")
        if size > self.max_api_bytes:
            raise DeferredDownload("API_SIZE_LIMIT", size)
        if size > remaining:
            raise RuntimeError("Spool limit reached")
        endpoint = "/executions/" + quote(eid, safe="")
        with self.get(endpoint, params={"includeData": "true"}, stream=True) as response:
            written = 0
            with os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
                for chunk in response.iter_content(chunk_size=1024 * 1024):
                    written += len(chunk)
                    if written > remaining:
                        raise RuntimeError("Spool limit reached")
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())


def validate(path: Path, row) -> tuple[dict, str, str]:
    # Validate the ENTIRE JSON stream, without materializing hundreds of MB of node output.
    import ijson
    scalar = {"id", "workflowId", "startedAt", "stoppedAt", "status", "finished",
              "waitTill", "deletedAt", "dataTooLargeToDisplay", "jsonSizeBytes",
              "binaryDataSizeBytes", "workflowVersionId", "workflowData.name"}
    record = {}
    has_data = False
    has_run = False
    run_roots = ("data.resultData.runData", "data.runData")
    with path.open("rb") as f:
        for prefix, event, value in ijson.parse(f):
            if prefix in scalar and event in ("string", "number", "boolean", "null"):
                record[prefix] = value
            if prefix == "data" and event == "start_map":
                has_data = True
            if event == "start_map" and any(prefix.startswith(root + ".") and prefix.endswith(".item")
                                            for root in run_roots):
                has_run = True
    if str(record.get("id")) != row["id"]:
        raise ValueError("Response is not the requested execution")
    if str(record.get("workflowId")) != row["workflow_id"]:
        raise ValueError("Workflow ID mismatch")
    if not terminal(record):
        raise NotReady("Execution not terminal")
    if record.get("dataTooLargeToDisplay") not in (False, None):
        raise NotReady("n8n execution exceeds display limit; full data not returned")
    if not has_data:
        raise NotReady("n8n returned no execution data")
    # Empty runData may be a valid no-op. Archive it, but never destroy the source on such evidence.
    stopped = record.get("stoppedAt")
    record["complete_for_purge"] = bool(
        has_run and isinstance(stopped, str) and stopped and
        str(record.get("status", "")).lower() in TERMINAL and not record.get("waitTill") and
        not record.get("deletedAt") and record.get("dataTooLargeToDisplay") is not True and
        record.get("binaryDataSizeBytes") == 0
    )
    if record["complete_for_purge"]:
        try:
            datetime.fromisoformat(stopped.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            record["complete_for_purge"] = False
    name = clean(record.get("workflowData.name") or row["workflow_id"])
    date, month = stamp(record)
    return record, f"{name}__{date}__execution_{clean(row['id'])}.json", month


def qstr(s: str):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


class Drive:
    def __init__(self, service, store, namespace, root_name):
        self.api = service.files()
        self.store = store
        self.ns = namespace
        self.root_name = root_name
        self.folder_cache = {}

    def list_props(self, key, value, parent=None):
        q = "trashed = false and appProperties has { key='archiveNamespace' and value=" + qstr(self.ns) + " }"
        q += " and appProperties has { key=" + qstr(key) + " and value=" + qstr(value) + " }"
        if parent:
            q += " and " + qstr(parent) + " in parents"
        result = []
        cursor = None
        while True:
            page = self.api.list(q=q, spaces="drive", pageSize=100,
                                 pageToken=cursor, fields="nextPageToken,files(" + DRIVE_FIELDS + ")").execute(num_retries=3)
            result += page.get("files", [])
            cursor = page.get("nextPageToken")
            if not cursor:
                return result

    def generate(self):
        return self.api.generateIds(count=1, space="drive").execute(num_retries=3)["ids"][0]

    def get(self, fid):
        from googleapiclient.errors import HttpError
        try:
            return self.api.get(fileId=fid, fields=DRIVE_FIELDS).execute(num_retries=3)
        except HttpError as exc:
            if exc.resp.status == 404:
                return None
            raise

    def create_folder(self, key, name, parent=None):
        if key in self.folder_cache:
            return self.folder_cache[key]
        fid = self.store.folder(key)
        if fid:
            existing = self.get(fid)
            if existing and not existing.get("trashed") and existing.get("appProperties", {}).get("folderKey") == key:
                if parent and parent not in existing.get("parents", []):
                    raise RuntimeError("Archive folder moved outside expected parent")
                self.folder_cache[key] = fid
                return fid
            if existing:
                raise RuntimeError("Archive folder is trashed or does not match expected key")
        else:
            matches = self.list_props("folderKey", key, parent)
            if len(matches) > 1:
                raise RuntimeError("Multiple matching folders; manual resolution required")
            fid = matches[0]["id"] if matches else self.generate()
            self.store.save_folder(key, fid)
            if matches:
                self.folder_cache[key] = fid
                return fid
        props = {"archiveNamespace": self.ns, "folderKey": key}
        body = {"id": fid, "name": name, "mimeType": "application/vnd.google-apps.folder",
                "appProperties": props}
        if parent:
            body["parents"] = [parent]
        from googleapiclient.errors import HttpError
        try:
            self.api.create(body=body, fields="id").execute(num_retries=3)
        except HttpError as exc:
            if exc.resp.status != 409:
                raise
            actual = self.get(fid)
            if not actual or actual.get("appProperties") != props:
                raise RuntimeError("Folder ID collision") from exc
        self.folder_cache[key] = fid
        return fid

    def verify(self, actual, row, parent):
        if not actual or actual.get("trashed") or actual.get("md5Checksum") != row["checksum"]                 or int(actual.get("size") or -1) != row["size"] or parent not in actual.get("parents", [])                 or actual.get("appProperties", {}).get("executionId") != row["id"]                 or actual.get("appProperties", {}).get("archiveNamespace") != self.ns                 or actual.get("appProperties", {}).get("workflowId") != row["workflow_id"]:
            raise ValueError("Drive checksum, size, parent or identity mismatch; spool retained")

        if dict(row).get("redacted", 0):
            if actual.get("appProperties", {}).get("archiveRepresentation") != "credential-redacted-v1":
                raise ValueError("Drive archive representation mismatch; spool retained")

    def upload(self, row):
        from googleapiclient.http import MediaFileUpload
        from googleapiclient.errors import HttpError
        root = self.create_folder("root", self.root_name)
        workflow_name = row["name"].rsplit("__", 2)[0]
        workflow_key = "workflow:" + row["workflow_id"]
        workflow_folder = self.create_folder(workflow_key, clean(workflow_name) + " [" + clean(row["workflow_id"]) + "]", root)
        parent = self.create_folder(workflow_key + ":" + row["month"], row["month"], workflow_folder)
        self.store.update(row["id"], drive_parent=parent)
        fid = row["drive_id"]
        if not fid:
            matches = self.list_props("executionId", row["id"], parent)
            if len(matches) > 1:
                raise RuntimeError("Multiple files for execution; manual resolution required")
            fid = matches[0]["id"] if matches else self.generate()
            self.store.update(row["id"], drive_id=fid)
            if matches:
                self.verify(matches[0], row, parent)
                return fid
        else:
            existing = self.get(fid)
            if existing:
                try:
                    self.verify(existing, row, parent)
                    return fid
                except ValueError:
                    if row["redacted"] or not row["archive_complete"] or not row["repair_checksum"]:
                        raise
                    legacy = {**dict(row), "size": row["repair_size"], "checksum": row["repair_checksum"]}
                    self.verify(existing, legacy, parent)
                    # Only overwrite an explicitly selected, verified small placeholder bearing the truncation flag.
                    if int(existing.get("size", -1)) > 5 * 1024 * 1024:
                        raise ValueError("Legacy repair placeholder too large")
                    raw = self.api.get_media(fileId=fid).execute(num_retries=2)
                    if len(raw) != legacy["size"] or hashlib.md5(raw, usedforsecurity=False).hexdigest() != legacy["checksum"]:
                        raise ValueError("Legacy repair placeholder checksum mismatch")
                    stub = json.loads(raw)
                    if (str(stub.get("id")) != row["id"] or str(stub.get("workflowId")) != row["workflow_id"]
                            or stub.get("dataTooLargeToDisplay") is not True):
                        raise ValueError("Legacy archive is not a confirmed truncated placeholder")
                    media = MediaFileUpload(row["path"], mimetype="application/json", chunksize=4 * 1024 * 1024, resumable=True)
                    request = self.api.update(fileId=fid, media_body=media, fields=DRIVE_FIELDS)
                    result = None
                    while result is None:
                        _, result = request.next_chunk(num_retries=3)
                    self.verify(self.get(fid), row, parent)
                    return fid
        body = {"id": fid, "name": row["name"], "mimeType": "application/json",
                "parents": [parent],
                "appProperties": {"archiveNamespace": self.ns, "executionId": row["id"],
                                  "workflowId": row["workflow_id"]}}
        if row["redacted"]:
            body["appProperties"]["archiveRepresentation"] = "credential-redacted-v1"
        media = MediaFileUpload(row["path"], mimetype="application/json", chunksize=4 * 1024 * 1024, resumable=True)
        request = self.api.create(body=body, media_body=media, fields=DRIVE_FIELDS)
        try:
            result = None
            while result is None:
                _, result = request.next_chunk(num_retries=3)
        except HttpError as exc:
            if exc.resp.status != 409:
                raise
        self.verify(self.get(fid), row, parent)
        return fid


def safe_error(exc):
    # Avoid logging API payloads, query strings, tokens or node data.
    status = getattr(getattr(exc, "resp", None), "status", None)
    if isinstance(exc, (NotReady, Unavailable,)):  # controlled messages
        return str(exc)
    if isinstance(exc, RuntimeError) and (re.fullmatch(r"n8n HTTP [0-9]{3}", str(exc)) or str(exc) in {"Spool limit reached", "MAX_SCAN_PAGES reached; increase to cover all retained executions", "Drive unavailable", "Archive folder moved outside expected parent", "Archive folder is trashed or does not match expected key", "Multiple matching folders; manual resolution required", "Multiple files for execution; manual resolution required"}):
        return str(exc)
    return type(exc).__name__ + (f" HTTP {status}" if status else "")


def scrub_spool(path, row, allowance):
    """Prepare private spooled data for upload. Preserve exact bytes when clean.

    A distinct filename durably distinguishes transformed bytes even after a
    crash before the SQLite state commit. Never treat redacted bytes as original.
    """
    record, name, month = validate(path, row)
    if path.name.endswith(".redacted.json"):
        # The path is not a security assertion: re-scan at every upload.
        is_redacted = True
        destination = path
    else:
        is_redacted = False
        destination = path.with_suffix(".redacted.json")
    tmp = destination.with_suffix(".redaction.part")
    tmp.unlink(missing_ok=True)
    try:
        changes = redact_file(path, tmp, allowance)
        if changes and is_redacted:
            # A previously sanitized spool file must not contain credentials.
            raise RedactionError("previously redacted spool failed verification")
        if changes:
            # An explicitly requested repair can only replace the verified old
            # placeholder with exact source bytes. Never overwrite historical
            # Drive content with a transformed representation.
            if row["repair_checksum"]:
                raise RedactionError("redacted history repair requires separate review")
            record, name, month = validate(tmp, row)
            if destination.exists():
                # Crash recovery: compare transformed bytes before trusting it.
                if hashes(destination) != hashes(tmp):
                    raise RedactionError("redacted spool conflict")
            else:
                tmp.replace(destination)
            return destination, record, name, month, True
        return path, record, name, month, is_redacted
    finally:
        tmp.unlink(missing_ok=True)


def download_jobs(source, store, spool, limit, max_bytes, allow, deny, newest_first=False):
    used = sum(p.stat().st_size for p in spool.glob("*.json"))
    done = 0
    for row in store.queue("pending", limit, allow, deny, newest_first):
        key = hashlib.sha256(row["id"].encode()).hexdigest()
        path = spool / (key + ".json")
        redacted = spool / (key + ".redacted.json")
        tmp = spool / (key + ".part")
        try:
            if not path.exists() and not redacted.exists():
                source.download(row["id"], tmp, max_bytes - used)
                validate(tmp, row)
                tmp.replace(path)
                used += path.stat().st_size
            # If a crash left a redacted file and its raw source, re-scrub the
            # latter and compare the two before replacing durable state.
            raw = path if path.exists() else redacted
            output, record, name, month, transformed = scrub_spool(raw, row, max_bytes - used)
            size, checksum = hashes(output)
            store.update(row["id"], status="downloaded", path=str(output), name=name, month=month,
                         size=size, checksum=checksum, attempts=0, retry_at=0, reason=None,
                         archive_complete=int(record["complete_for_purge"] and not transformed),
                         source_stopped=record.get("stoppedAt"),
                         source_json_size=int(record.get("jsonSizeBytes") or 0),
                         redaction_version=REDACTION_VERSION, redacted=int(transformed))
            # Commit durable identity before removing raw spool; n8n untouched.
            if raw != output:
                used += size - raw.stat().st_size
                raw.unlink(missing_ok=True)
            done += 1
            if used >= max_bytes:
                break
        except DeferredDownload as exc:
            store.update(row["id"], status="deferred", reason=str(exc), retry_at=0,
                         source_json_size=exc.size, archive_complete=0)
            LOG.warning("deferred execution=%s: %s size=%s", row["id"], str(exc), exc.size)
        except RedactionError:
            # Deliberately retain private local spool and n8n origin. Never
            # write credential-bearing contents or exception values to logs.
            store.update(row["id"], status="deferred", reason="REDACTION_UNSAFE", retry_at=0, archive_complete=0)
            LOG.warning("deferred execution=%s: REDACTION_UNSAFE", row["id"])
        except Exception as exc:
            LOG.warning("download execution=%s: %s", row["id"], safe_error(exc))
            store.fail(row, safe_error(exc), isinstance(exc, Unavailable))
            if isinstance(exc, NotReady) and path.exists():
                used -= path.stat().st_size
                path.unlink(missing_ok=True)
        finally:
            tmp.unlink(missing_ok=True)
    return done


def upload_jobs(drive, store, limit, allow, deny, newest_first=False, after_upload=None, max_bytes=20*1024**3):
    done = 0
    for row in store.queue("downloaded", limit, allow, deny, newest_first):
        try:
            path = Path(row["path"])
            if not path.exists() or hashes(path) != (row["size"], row["checksum"]):
                raise ValueError("Spool missing or corrupted")
            # Old versions may have queued raw spool files. Every upload,
            # including retry, is filtered before any outbound Drive request.
            used = sum(p.stat().st_size for p in path.parent.glob("*.json"))
            output, record, name, month, transformed = scrub_spool(path, row, max_bytes - used)
            if row["redacted"] and not transformed:
                raise RedactionError("redacted spool lost representation")
            if row["repair_checksum"] and (transformed or not record["complete_for_purge"]):
                raise RedactionError("repair is not an exact complete archive")
            size, checksum = hashes(output)
            store.update(row["id"], path=str(output), name=name, month=month, size=size, checksum=checksum,
                         archive_complete=int(record["complete_for_purge"] and not transformed),
                         source_stopped=record.get("stoppedAt"), source_json_size=int(record.get("jsonSizeBytes") or 0),
                         redaction_version=REDACTION_VERSION, redacted=int(transformed))
            if path != output:
                path.unlink(missing_ok=True)
                path = output
            # Clean raw duplicate left by crash after SQLite commit.
            if transformed:
                old = path.with_name(path.name.removesuffix(".redacted.json") + ".json")
                old.unlink(missing_ok=True)
            row = store.db.execute("SELECT * FROM jobs WHERE id=?", (row["id"],)).fetchone()
            fid = drive.upload(row)
            # Update durable state before removing the recoverable spool copy.
            store.update(row["id"], status="uploaded", drive_id=fid, retry_at=0, reason=None,
                         purge_state="eligible" if row["archive_complete"] else "unverified",
                         repair_size=None, repair_checksum=None)
            path.unlink(missing_ok=True)
            done += 1
            if after_upload is not None:
                # The durable verified-upload record is committed before attempting source deletion.
                try:
                    after_upload(row["id"])
                except Exception as exc:
                    LOG.warning("post-upload cleanup deferred execution=%s: %s", row["id"], safe_error(exc))
        except RedactionError:
            store.update(row["id"], status="deferred", reason="REDACTION_UNSAFE", retry_at=0, archive_complete=0)
            LOG.warning("deferred execution=%s: REDACTION_UNSAFE", row["id"])
        except Exception as exc:
            LOG.warning("upload execution=%s: %s", row["id"], safe_error(exc))
            if isinstance(exc, NotReady):
                # Old versions could spool a truncated response; remove only that invalid local copy and retry source.
                path.unlink(missing_ok=True)
                store.update(row["id"], status="pending", archive_complete=0, reason=safe_error(exc), retry_at=now()+60)
            else:
                store.fail(row, safe_error(exc))
    return done

def purge_jobs(source, delete_source, drive, store, limit, allow, deny, only_id=None):
    """Delete only an individually reverified full archive, using an explicit delete credential."""
    done = 0
    if only_id is None:
        rows = store.queue_purge(limit, allow, deny)
    else:
        row = store.db.execute("SELECT * FROM jobs WHERE id=?", (only_id,)).fetchone()
        rows = [row] if row and row["workflow_id"] in allow - deny and row["status"]=="uploaded" and row["archive_complete"] and row["redaction_version"]==REDACTION_VERSION and not row["redacted"] and row["purge_state"] in ("eligible","deleting") and row["purge_retry_at"]<=now() else []
    for row in rows:
        eid = row["id"]
        try:
            if not row["drive_id"] or not row["drive_parent"] or not row["checksum"] or not row["source_stopped"]:
                raise ValueError("Missing complete archive provenance")
            drive.verify(drive.get(row["drive_id"]), row, row["drive_parent"])
            try:
                meta = source.metadata(eid)
            except Unavailable:
                store.update(eid, purge_state="source_missing", purged_at=now(), purge_reason="source already absent")
                continue
            if (str(meta.get("id")) != eid or str(meta.get("workflowId")) != row["workflow_id"]
                    or str(meta.get("status", "")).lower() not in TERMINAL
                    or meta.get("stoppedAt") != row["source_stopped"] or meta.get("waitTill") or meta.get("deletedAt")):
                raise ValueError("Source identity or terminal state changed")
            if row["source_json_size"] and meta.get("jsonSizeBytes") not in (None, row["source_json_size"]):
                raise ValueError("Source execution data size changed")
            store.update(eid, purge_state="deleting", purge_reason=None)
            deleted = delete_source.delete_execution(eid)
            try:
                source.metadata(eid)
            except Unavailable:
                store.update(eid, purge_state="deleted" if deleted else "source_missing",
                             purged_at=now(), purge_retry_at=0, purge_reason=None)
                done += bool(deleted)
                LOG.info("Verified archive; source execution=%s %s", eid, "deleted" if deleted else "already absent")
            else:
                raise RuntimeError("Source deletion not yet verified")
        except Exception as exc:
            attempts = row["purge_attempts"] + 1
            store.update(eid, purge_state="eligible", purge_attempts=attempts,
                         purge_retry_at=now()+min(3600,15*(2**min(attempts,8))),
                         purge_reason=safe_error(exc))
            LOG.warning("purge execution=%s deferred: %s", eid, safe_error(exc))
    return done


def google_service(token_path):
    from google.oauth2.credentials import Credentials
    from googleapiclient.discovery import build
    credentials = Credentials.from_authorized_user_file(token_path, scopes=SCOPE)
    return build("drive", "v3", credentials=credentials, cache_discovery=False)


def as_set(key):
    return {x.strip() for x in os.environ.get(key, "").split(",") if x.strip()}


def env_int(key, default, minimum=1):
    val = int(os.environ.get(key, default))
    if val < minimum:
        raise ValueError(key + " must be >= " + str(minimum))
    return val


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true", help="Run one scan and one batch only")
    parser.add_argument("--repair-execution", help="Requeue one legacy uploaded truncated placeholder; run with worker stopped")
    parser.add_argument("--retry-deferred-execution", help="Requeue one deferred execution; keep worker stopped")
    parser.add_argument("--status", action="store_true", help="Print durable queue counts without network access")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    state = Path(os.environ.get("STATE_DIR", "/state"))
    state.mkdir(parents=True, exist_ok=True)
    spool = state / "spool"
    spool.mkdir(exist_ok=True, mode=0o700)
    store = Store(state / "archive.sqlite3")
    if args.status:
        print(json.dumps(store.counts(), sort_keys=True))
        return
    # Prevent a second worker from writing to the same persistent spool/SQLite DB.
    import fcntl
    lock = (state / "worker.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Another archiver already owns this state directory.")
    ns = os.environ.get("ARCHIVE_NAMESPACE", "n8n-local")
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,60}", ns):
        raise ValueError("Invalid ARCHIVE_NAMESPACE")
    base = os.environ.get("N8N_API_URL", "http://host.docker.internal:5678/api/v1")
    store.bind_instance(ns + "|" + base.rstrip("/"))
    api_key = os.environ.get("N8N_API_KEY", "").strip()
    if not api_key:
        raise SystemExit("Set N8N_API_KEY in .env.")
    max_api_bytes = env_int("MAX_API_EXECUTION_MIB", 100) * 1024 ** 2
    source = N8n(base, api_key, max_api_bytes=max_api_bytes)
    token = os.environ.get("GOOGLE_TOKEN_FILE", "/run/archiver-secrets/token.json")
    root_name = os.environ.get("ARCHIVE_FOLDER_NAME", "n8n Execution Archive")
    # Fail closed: no workflow is archived unless explicitly whitelisted.
    allow = as_set("WORKFLOW_WHITELIST")
    deny = as_set("EXCLUDE_WORKFLOW_IDS")
    if not allow - deny:
        raise SystemExit("Set WORKFLOW_WHITELIST in .env to the workflow IDs to archive.")
    if args.repair_execution:
        store.request_repair(args.repair_execution, allow, deny)
        print("Execution queued for verified repair; no deletion performed.")
        return
    if args.retry_deferred_execution:
        store.retry_deferred(args.retry_deferred_execution, allow, deny)
        print("Deferred execution queued for guarded retry; no deletion performed.")
        return
    purge_enabled = os.environ.get("DELETE_AFTER_ARCHIVE", "false").strip().lower() == "true"
    delete_key = os.environ.get("N8N_DELETE_API_KEY", "").strip()
    delete_source = N8n(base, delete_key) if purge_enabled and delete_key else None
    if purge_enabled and delete_source is None:
        LOG.error("DELETE_AFTER_ARCHIVE requested but N8N_DELETE_API_KEY missing; archive only, cleanup disabled.")
    batch = env_int("BATCH_SIZE", 100)
    interval = env_int("POLL_SECONDS", 900, 60)
    max_pages = env_int("MAX_SCAN_PAGES", 200)
    max_bytes = env_int("MAX_SPOOL_GIB", 20) * 1024 ** 3
    # Clean only temporary files and uploaded spool leftovers owned by this service.
    for p in spool.glob("*.part"):
        p.unlink(missing_ok=True)
    for row in store.db.execute("SELECT path FROM jobs WHERE status='uploaded' AND path IS NOT NULL"):
        p = Path(row[0])
        if p.parent == spool:
            p.unlink(missing_ok=True)
    control = ScanRequests()
    control_token = os.environ.get("ARCHIVER_TRIGGER_TOKEN", "").strip()
    manual_pages = env_int("MANUAL_SCAN_PAGES", 2)
    if manual_pages > max_pages:
        manual_pages = max_pages
    if control_token and not args.once:
        start_control(control, control_token, host="0.0.0.0", port=8788)
        LOG.info("Authenticated on-demand control enabled (container port 8788)")
    drive = None
    scan_at = 0
    while True:
        manual = control.begin()
        discovered = 0
        problems = 0
        drive_unavailable = False
        if manual or now() >= scan_at:
            for workflow_id in sorted(allow - deny):
                try:
                    pages = source.pages(max_pages, workflow_id)
                    # Manual requests scan recent pages first without waiting for a historic backfill.
                    for page in (islice(pages, manual_pages) if manual else pages):
                        discovered += store.discover(page, {workflow_id}, deny)
                except Exception as exc:
                    problems += 1
                    LOG.error("scan incomplete for workflow=%s: %s", workflow_id, safe_error(exc))
            LOG.info("scan complete: %s new executions; %s workflow scan errors", discovered, problems)
            if not manual:
                scan_at = now() + interval
        downloads = download_jobs(source, store, spool, batch, max_bytes, allow, deny, newest_first=bool(manual))
        uploads = 0
        try:
            if drive is None:
                drive = Drive(google_service(token), store, ns, root_name)
            drive.folder_cache.clear()
            callback = None
            if delete_source is not None:
                callback = lambda eid: purge_jobs(source, delete_source, drive, store, 1, allow, deny, only_id=eid)
            uploads = upload_jobs(drive, store, batch, allow, deny, newest_first=bool(manual), after_upload=callback, max_bytes=max_bytes)
            if delete_source is not None:
                purged = purge_jobs(source, delete_source, drive, store, batch, allow, deny)
                LOG.info("Verified source cleanup retries deleted=%s", purged)
        except Exception as exc:
            LOG.error("Drive unavailable: %s; downloaded JSON remains in spool", safe_error(exc))
            drive = None
            drive_unavailable = True
        counts = store.counts()
        LOG.info("downloaded=%s uploaded=%s queue=%s", downloads, uploads, counts)
        if manual:
            eligible_counts = store.counts(allow, deny)
            pending = eligible_counts.get("pending", 0)
            downloaded = eligible_counts.get("downloaded", 0)
            deferred = eligible_counts.get("deferred", 0)
            # This confirms one fast pass, not an exhaustive history scan.
            status = "partial" if problems or drive_unavailable or pending or downloaded or deferred else "completed"
            control.finish(manual, status, discovered=discovered, downloaded=downloads,
                           uploaded=uploads, scanErrors=problems, driveUnavailable=drive_unavailable,
                           pending=pending, waitingUpload=downloaded, deferred=deferred)
            LOG.info("On-demand archive pass finished: %s", status)
        if args.once:
            return
        control.wait(2 if downloads == batch or uploads == batch else min(60, interval))


if __name__ == "__main__":
    main()


