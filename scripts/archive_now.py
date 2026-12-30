"""Request and verify a single on-demand archiver pass through the n8n bridge."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from urllib.parse import urlparse
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def validate_git_request():
    """Only accepted explicit main-branch request commits contain one new marker."""
    if os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch":
        return
    before, after = os.environ.get("BEFORE", ""), os.environ.get("AFTER", "")
    if not all(re.fullmatch(r"[a-f0-9]{40}", x) and x != "0"*40 for x in (before, after)):
        raise ValueError("Invalid request commit")
    lines = subprocess.check_output(["git", "diff", "--name-status", "--no-renames", before, after], text=True).splitlines()
    if len(lines) != 1:
        raise ValueError("One newly added request marker required")
    status, _, path = lines[0].partition("\t")
    if status != "A" or not re.fullmatch(r"archive-requests/[A-Za-z0-9_-]+\.json", path):
        raise ValueError("Unexpected change in request commit")
    if json.loads(open(path, encoding="utf-8").read()) != {"schemaVersion": 1, "action": "scan"}:
        raise ValueError("Invalid request marker")


def configuration():
    url = os.environ.get("ARCHIVER_TRIGGER_URL", "").strip()
    token = os.environ.get("ARCHIVER_TRIGGER_TOKEN", "").strip()
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("ARCHIVER_TRIGGER_URL must be an HTTPS webhook URL without credentials or query")
    if not re.fullmatch(r"[A-Za-z0-9._~-]{32,128}", token):
        raise ValueError("Set the strong ARCHIVER_TRIGGER_TOKEN secret")
    client = os.environ.get("CF_ACCESS_CLIENT_ID", "").strip()
    secret = os.environ.get("CF_ACCESS_CLIENT_SECRET", "").strip()
    if bool(client) != bool(secret):
        raise ValueError("Cloudflare service-token secrets must be set together")
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
               "User-Agent": "n8nExecutionArchiver/1.0", "Accept": "application/json"}
    if client:
        headers.update({"CF-Access-Client-Id": client, "CF-Access-Client-Secret": secret})
    return url, headers


def call(url, headers, action, request_id):
    req = Request(url, method="POST", headers=headers,
                  data=json.dumps({"action": action, "requestId": request_id}).encode())
    try:
        with build_opener(NoRedirect).open(req, timeout=30) as r:
            body = json.loads(r.read(16385))
    except HTTPError as exc:
        raise RuntimeError(f"Archiver gateway HTTP {exc.code}") from None
    except (URLError, TimeoutError, ValueError):
        raise RuntimeError("Archiver gateway unavailable or invalid response") from None
    if not isinstance(body, dict) or body.get("requestId") != request_id:
        raise RuntimeError("Archiver acknowledgement did not match request")
    return body


def main():
    validate_git_request()
    url, headers = configuration()
    run = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    if not re.fullmatch(r"[0-9]+", run) or not re.fullmatch(r"[0-9]+", attempt):
        raise ValueError("Invalid GitHub run context")
    request_id = f"github-{run}-{attempt}"
    result = call(url, headers, "scan", request_id)
    print("Archive request accepted. Waiting for the existing worker.", flush=True)
    deadline = time.monotonic() + 480
    while result.get("status") in ("queued", "running") and time.monotonic() < deadline:
        time.sleep(8)
        result = call(url, headers, "status", request_id)
    state = result.get("status")
    if state not in ("completed", "partial", "failed"):
        raise RuntimeError("Archive request has not completed; worker may still be running")
    counts = {k: result[k] for k in ("discovered", "downloaded", "uploaded", "scanErrors", "pending", "waitingUpload", "deferred")
              if type(result.get(k)) is int and result[k] >= 0}
    print(json.dumps({"status": state, **counts}, sort_keys=True))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("### On-demand archive pass\n\n")
            f.write("Status: **" + state + "**\n\n")
            for k, v in counts.items():
                f.write(f"- {k}: {v}\n")
    if state != "completed":
        raise RuntimeError("Archive pass incomplete: review pending uploads or scan errors")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Only known, deliberately short errors; never print request/HTTP bodies or secrets.
        message = str(exc) if isinstance(exc, (ValueError, RuntimeError)) and str(exc).startswith(
            ("Invalid ", "One ", "Unexpected ", "ARCHIVER_", "Set the ", "Cloudflare ", "Archiver ", "Archive ")) else type(exc).__name__
        print("Archive now: " + message, file=sys.stderr)
        sys.exit(1)
