"""Read-only n8n execution exporter; preserve the exact API JSON bytes."""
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
        self.db.commit()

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
    def __init__(self, base: str, api_key: str):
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
        endpoint = "/executions/" + quote(eid, safe="")
        with self.get(endpoint, params={"includeData": "true"}, stream=True) as response:
            written = 0
            with file.open("wb") as out:
                for chunk in response.iter_content(chunk_size=1024 * 1024):
                    written += len(chunk)
                    if written > remaining:
                        raise RuntimeError("Spool limit reached")
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())


def validate(path: Path, row) -> tuple[dict, str, str]:
    with path.open("rb") as f:
        record = json.load(f)
    if not isinstance(record, dict) or str(record.get("id")) != row["id"]:
        raise ValueError("Response is not the requested execution")
    if str(record.get("workflowId")) != row["workflow_id"]:
        raise ValueError("Workflow ID mismatch")
    if not terminal(record):
        raise NotReady("Execution not terminal")
    if record.get("data") is None:
        raise NotReady("n8n returned no execution data")
    workflow = record.get("workflowData") or {}
    name = clean(workflow.get("name") or row["workflow_id"])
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
        if not actual or actual.get("trashed") or actual.get("md5Checksum") != row["checksum"]                 or int(actual.get("size") or -1) != row["size"] or parent not in actual.get("parents", [])                 or actual.get("appProperties", {}).get("executionId") != row["id"]                 or actual.get("appProperties", {}).get("archiveNamespace") != self.ns:
            raise ValueError("Drive checksum, size, parent or identity mismatch; spool retained")

    def upload(self, row):
        from googleapiclient.http import MediaFileUpload
        from googleapiclient.errors import HttpError
        root = self.create_folder("root", self.root_name)
        workflow_name = row["name"].rsplit("__", 2)[0]
        workflow_key = "workflow:" + row["workflow_id"]
        workflow_folder = self.create_folder(workflow_key, clean(workflow_name) + " [" + clean(row["workflow_id"]) + "]", root)
        parent = self.create_folder(workflow_key + ":" + row["month"], row["month"], workflow_folder)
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
                self.verify(existing, row, parent)
                return fid
        body = {"id": fid, "name": row["name"], "mimeType": "application/json",
                "parents": [parent],
                "appProperties": {"archiveNamespace": self.ns, "executionId": row["id"],
                                  "workflowId": row["workflow_id"]}}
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
    if isinstance(exc, RuntimeError) and str(exc).startswith(("n8n HTTP ", "Spool limit", "MAX_SCAN_PAGES", "Drive ", "Archive folder", "Multiple ")):
        return str(exc)
    return type(exc).__name__ + (f" HTTP {status}" if status else "")


def download_jobs(source, store, spool, limit, max_bytes, allow, deny, newest_first=False):
    used = sum(p.stat().st_size for p in spool.glob("*.json"))
    done = 0
    for row in store.queue("pending", limit, allow, deny, newest_first):
        # Derive a filesystem-safe unique path independent of provider identifiers.
        key = hashlib.sha256(row["id"].encode()).hexdigest()
        path = spool / (key + ".json")
        tmp = spool / (key + ".part")
        try:
            # Recover a complete spool file from a crash after atomic rename.
            if not path.exists():
                source.download(row["id"], tmp, max_bytes - used)
                _, name, month = validate(tmp, row)
                size, checksum = hashes(tmp)
                tmp.replace(path)
                used += size
            else:
                _, name, month = validate(path, row)
                size, checksum = hashes(path)
            store.update(row["id"], status="downloaded", path=str(path), name=name, month=month,
                         size=size, checksum=checksum, attempts=0, retry_at=0, reason=None)
            done += 1
            if used >= max_bytes:
                break
        except Exception as exc:
            LOG.warning("download execution=%s: %s", row["id"], safe_error(exc))
            store.fail(row, safe_error(exc), isinstance(exc, Unavailable))
        finally:
            tmp.unlink(missing_ok=True)
    return done


def upload_jobs(drive, store, limit, allow, deny, newest_first=False):
    done = 0
    for row in store.queue("downloaded", limit, allow, deny, newest_first):
        try:
            path = Path(row["path"])
            if not path.exists() or hashes(path) != (row["size"], row["checksum"]):
                raise ValueError("Spool missing or corrupted")
            fid = drive.upload(row)
            # Update durable state before removing the recoverable spool copy.
            store.update(row["id"], status="uploaded", drive_id=fid, retry_at=0, reason=None)
            path.unlink(missing_ok=True)
            done += 1
        except Exception as exc:
            LOG.warning("upload execution=%s: %s", row["id"], safe_error(exc))
            store.fail(row, safe_error(exc))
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
    parser.add_argument("--status", action="store_true", help="Print durable queue counts without network access")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    state = Path(os.environ.get("STATE_DIR", "/state"))
    state.mkdir(parents=True, exist_ok=True)
    spool = state / "spool"
    spool.mkdir(exist_ok=True)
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
    source = N8n(base, api_key)
    token = os.environ.get("GOOGLE_TOKEN_FILE", "/run/archiver-secrets/token.json")
    root_name = os.environ.get("ARCHIVE_FOLDER_NAME", "n8n Execution Archive")
    # Fail closed: no workflow is archived unless explicitly whitelisted.
    allow = as_set("WORKFLOW_WHITELIST")
    deny = as_set("EXCLUDE_WORKFLOW_IDS")
    if not allow - deny:
        raise SystemExit("Set WORKFLOW_WHITELIST in .env to the workflow IDs to archive.")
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
            uploads = upload_jobs(drive, store, batch, allow, deny, newest_first=bool(manual))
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
            # This confirms one fast pass, not an exhaustive history scan.
            status = "partial" if problems or drive_unavailable or pending or downloaded else "completed"
            control.finish(manual, status, discovered=discovered, downloaded=downloads,
                           uploaded=uploads, scanErrors=problems, driveUnavailable=drive_unavailable,
                           pending=pending, waitingUpload=downloaded)
            LOG.info("On-demand archive pass finished: %s", status)
        if args.once:
            return
        control.wait(2 if downloads == batch or uploads == batch else min(60, interval))


if __name__ == "__main__":
    main()
