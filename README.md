# n8n Execution Archiver

A lightweight, independent Python service that regularly archives n8n execution JSON files to Google Drive. It runs in its own Docker container and uses the public n8n API (read-only by default). It does not execute or modify workflows, change n8n retention settings, or call any LLM. Optional, disabled-by-default cleanup can delete an individual terminal n8n execution only after its complete archive has been verified.

## Features

- Scans the explicitly whitelisted workflows immediately on startup, then waits 15 minutes by default between passes (not fixed wall-clock quarter-hour slots).
- Backfills retained executions, including successes, failures, crashes and cancellations. Running and waiting executions are picked up when they finish.
- Lists metadata in pages of 250, with a configurable scan limit. Processes the backlog oldest first, in batches.
- Fetches `GET /api/v1/executions/{id}?includeData=true` and validates the full response and filters recognized credentials before upload. Clean responses retain **original JSON bytes**, including case-distinct keys; transformed responses are explicitly recorded as credential-redacted archives, not raw originals. No truncation.
- Uses a persistent SQLite queue and local spool. If Google Drive is unavailable, downloaded files remain local and retry automatically. The verified outgoing spool is removed only after verification of the uploaded file's identity, size and MD5 checksum. A redundant local raw copy is removed after the sanitized spool state is committed; the source execution remains in n8n.
- Uses pre-generated Drive file IDs persisted before upload and archive identity properties to prevent duplicate uploads on retries.
- Organizes uploads into a private folder, with subfolders per workflow ID and UTC month. Does not automatically delete files on Drive or change their access permissions.

## Quick start (Docker Desktop on Windows)

Requirements: Docker Desktop with Docker Compose, an accessible self-hosted or cloud n8n instance, a dedicated n8n API key, and a Google account with the Drive API enabled via an OAuth Desktop client.

1. Clone this repository and open its directory.
2. Run `Setup.bat`. This creates local `.env`, `state/` and `secrets/` if missing.
3. Edit **`.env`**: set `N8N_API_URL`, `N8N_API_KEY` and **`WORKFLOW_WHITELIST`**. The whitelist is mandatory; the service refuses to start without at least one eligible workflow.
4. Configure Google OAuth as described below, put the downloaded Desktop OAuth client JSON at `secrets/client_secret.json`, and run `Setup.bat` again. Open the URL printed in the terminal in your browser and approve access.
5. For a first test, use one workflow ID and set `BATCH_SIZE=1` in `.env`:
   ```bash
   docker compose run --rm archiver python /app/archiver.py --once
   ```
   Check the resulting file in Google Drive. The service will select the oldest retained execution for the whitelisted workflow.
6. Set your complete whitelist and desired batch size, then run `Start.bat`.
7. Use `Stop.bat` if you want to stop archiving without deleting the local queue or any Drive files.

The container restarts automatically after Docker restarts, unless intentionally stopped. The Docker host must be powered on.

### Linux / macOS or manual setup

```bash
cp .env.example .env
mkdir -p secrets state
# Edit .env and put the Desktop OAuth client JSON in secrets/client_secret.json.
docker compose --profile setup build authorize
docker compose --profile setup run --rm --service-ports authorize
docker compose up -d --build archiver
docker compose logs -f archiver
```

On Docker Desktop, `http://host.docker.internal:5678/api/v1` normally reaches n8n when its port is published on the host. On Linux, ensure the n8n port is reachable from the Docker network. If n8n is in another container, join its Docker network and set the service hostname in `.env`. For remote n8n, use its HTTPS URL. All URLs must refer to an instance you administer or are authorized to archive.

### n8n API setup and workflow whitelist

In n8n, open **Settings → n8n API**, create a dedicated API key and save it locally as `N8N_API_KEY` in `.env`. When your edition supports scoped keys, choose only execution read/list permissions (`execution:read` and `execution:list`). Never paste your API key into the repository or a public issue.

To get a workflow ID, open that workflow in n8n and copy the ID from its editor URL (the part after `/workflow/`). Use IDs, not display names. For example, with entirely fictitious IDs:

```dotenv
N8N_API_URL=http://host.docker.internal:5678/api/v1
N8N_API_KEY=
WORKFLOW_WHITELIST=exampleWorkflowId123,exampleWorkflowId456
EXCLUDE_WORKFLOW_IDS=
```

Only listed workflows are queried for execution metadata, downloaded or uploaded. `EXCLUDE_WORKFLOW_IDS` takes precedence. An empty whitelist is not an implicit wildcard. After changing the whitelist, recreate the container (e.g. `docker compose up -d --force-recreate archiver`) to apply the new configuration. Pending downloads and uploads of removed workflows are paused; their local state is retained and can resume if later whitelisted again. Already uploaded files are not deleted.

### Google Drive OAuth (one-time setup)

1. In a Google Cloud project you control, enable Google Drive API.
2. Configure Google Auth Platform consent and create an OAuth Client ID of type **Desktop app**. When the app is in Testing, add your own Google account as a test user. External apps in Testing may receive refresh tokens that expire after seven days; choose the appropriate publishing configuration for your account or renew the authorization when needed.
3. Download the Desktop client JSON into the local, ignored `secrets/client_secret.json`.
4. Run Setup.bat (Windows) or `docker compose --profile setup run --rm --service-ports authorize`. It prints an OAuth URL. Open it in your browser on the same host, select the authorized Google account and approve the request; the callback is on localhost port 8765. The token is saved locally as `secrets/token.json`.
5. The archiver uses only the `drive.file` scope, not full Drive access. It creates its own archive root in your My Drive; no separate folder creation or service account is required.

If authorization expires or is revoked, stop the archiver, remove the old local token and repeat OAuth setup using the same account and client. Keep credentials out of Git and do not copy credentials from the n8n database.

## Configuration

All per-installation configuration lives in **`.env`**, created from the tracked **`.env.example`**. Real credentials belong in the ignored `.env` and `secrets/`; config values do not need code changes.

| Variable | Example/default | Purpose |
|---|---|---|
| `N8N_API_URL` | `http://host.docker.internal:5678/api/v1` | n8n public API base URL |
| `N8N_API_KEY` | Required, blank in example | Dedicated n8n API key (secret) |
| `WORKFLOW_WHITELIST` | Required, blank in example | Comma-separated workflow IDs; no wildcard |
| `EXCLUDE_WORKFLOW_IDS` | Empty | Comma-separated excluded IDs; overrides whitelist |
| `ARCHIVE_NAMESPACE` | `n8n-local` | Stable instance identity; use a different namespace and state directory for a different/reset n8n instance |
| `ARCHIVE_FOLDER_NAME` | `n8n Execution Archive` | Initial name of the private Drive archive root |
| `POLL_SECONDS` | `900` | Frequency of metadata scans, at least 60 seconds |
| `BATCH_SIZE` | `100` | Maximum downloads and uploads per processing pass |
| `MAX_SCAN_PAGES` | `200` | Max pages of 250 entries per workflow scan; increase for larger backlogs |
| `MAX_SPOOL_GIB` | `20` | Local pending-JSON limit, in GiB; choose based on free disk space |
| `MAX_API_EXECUTION_MIB` | `100` | Preflight limit on the source's declared JSON size; large or unknown-size executions are deferred, not downloaded or deleted |
| `ARCHIVER_TRIGGER_TOKEN` | Empty | Optional raw high-entropy secret; blank disables the control listener |
| `ARCHIVER_CONTROL_PORT` | `8788` | Host loopback port mapped to the worker's internal port 8788 |
| `MANUAL_SCAN_PAGES` | `2` | Recent pages per whitelisted workflow for bounded manual passes |
| `DELETE_AFTER_ARCHIVE` | `false` | Opt-in source execution cleanup only after full, verified archive |
| `N8N_DELETE_API_KEY` | Empty | Separate scoped n8n execution-delete API key (secret) |

Advanced container paths are defined in Compose: the `state/` host directory maps to `/state`, and the `secrets/` directory maps to `/run/archiver-secrets`. The process reads optional `STATE_DIR` and `GOOGLE_TOKEN_FILE` environment overrides; the setup helper reads `GOOGLE_SECRETS_DIR`. If overriding these paths, update the corresponding volume mounts too.

## Archive layout

Examples use fictional workflows and execution IDs. UTC timestamps and workflow names are taken from the execution snapshot.

```text
n8n Execution Archive/
  ExampleWorkflow [exampleWorkflowId123]/
    2026-01/
      ExampleWorkflow__2026-01-05_09-30-00__execution_100001.json
  AnotherWorkflow [exampleWorkflowId456]/
    2026-01/
      AnotherWorkflow__2026-01-05_10-00-00__execution_100002.json
```

The stable workflow ID keeps its archive associated with the same workflow even if the workflow display name changes. The filename includes the display name and execution ID. Search the Drive archive by these names or IDs.

## Operation

```bash
docker compose logs -f archiver
docker compose exec archiver python /app/archiver.py --status
docker compose stop archiver
```

The durable queue reports:
- `pending`: discovered but not downloaded.
- `downloaded`: local JSON is complete; upload still pending.
- `uploaded`: file verified on Drive.
- `missing`: n8n returned 404 when requesting the execution.
- `deferred`: metadata declares a size above the preflight limit, the size is unavailable, or bounded redaction could not be completed safely. The row and repair identity are retained and the worker continues with other eligible records. API size deferrals occur before a full-response request. Redaction deferrals may retain a private local spool after download; no failed-redaction content is uploaded and the source is not deleted. Manual passes report `partial` and a `deferred` count if such jobs remain.

Transient requests retry with backoff. If the Google account runs out of storage or authorization fails, downloaded files remain in the local spool. If the spool reaches its configured limit, further downloads wait for space. Keep the host powered on, monitor disk/Drive quota and preserve the local `state/` directory. Do not start multiple workers on the same state directory. Logs do not include execution payloads, tokens or API response bodies.

The exporter can only archive data still retained and accessible via n8n's API. It cannot recover already-pruned execution data, data never saved by n8n, redacted data, or binary files externally stored and not embedded in the API JSON. Large JSON files may require additional processing by the consumer.

### Security and privacy

n8n executions can contain personal information, API credentials or confidential business data. Keep the archive private. Do not whitelist workflows that you are not entitled to archive. Review your n8n scopes, Google account, and the folder sharing settings before enabling periodic runs. The repository excludes `.env`, credential files, SQLite/spool data and exported execution JSONs; never force-add them. Rotate exposed credentials immediately.

### Reviewing an execution in ChatGPT

If ChatGPT has access to your Google Drive, you can ask for example:

> Find the latest execution of ExampleWorkflow in n8n Execution Archive and compare it with the previous two. Identify failures, decisions and recommendations. If the file cannot be read in full, say what is missing.

## Tests

```bash
python -m unittest -v test_archiver.py
```

The tests use mock sources and uploads to validate the allowlist, pagination, byte preservation, crash recovery, disk spool, duplicate prevention and checksum verification. The Docker build, real OAuth consent and API connectivity must be validated on the deployment host.

## References

- [n8n execution data management](https://docs.n8n.io/hosting/scaling/execution-data/)
- [Google OAuth for desktop apps](https://developers.google.com/identity/protocols/oauth2/native-app)
- [Google Drive API scopes](https://developers.google.com/workspace/drive/api/guides/api-specific-auth)
- [Google Drive uploads](https://developers.google.com/drive/api/guides/manage-uploads)

## On-demand archive (optional)

This adds an **authenticated manual request**, without replacing the periodic scan or starting a second worker. The request wakes the existing worker. If a scan/upload is already in progress, requests queue and coalesce into its next pass. Manual passes read the most recent `MANUAL_SCAN_PAGES` pages per **already whitelisted** workflow and prioritize newest pending downloads/uploads; scheduled full scans still process the historical backlog oldest first. Request status reports one fast pass, not an exhaustive history scan or a guarantee that a still-running n8n execution is archived. Only completed executions are collected.

### One-time installation on the Docker/n8n host

1. Pull the updated repository. Keep the existing local `.env`, `state/` and `secrets/` directories; no Google reauthorization should be necessary.
2. Generate a random secret locally (PowerShell example):
   ```powershell
   $bytes = New-Object byte[] 32
   [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
   $token = -join ($bytes | ForEach-Object { $_.ToString("x2") })
   Set-Clipboard -Value $token
   ```
   Add `ARCHIVER_TRIGGER_TOKEN=<your generated token>` to the ignored `.env`. Optionally set `ARCHIVER_CONTROL_PORT=8788` (the default) and `MANUAL_SCAN_PAGES=2`. A blank token disables the control listener. **Never send the token in chat or commit it.**
3. Run `docker compose up -d --build archiver` (or `Start.bat`). The control port is only published on the host's **127.0.0.1**, not a public interface. If the default port is occupied, choose a different host port in `.env` and update the bridge accordingly.
4. Import `n8n/ArchiveLogsNow.json` into your local n8n. Create an n8n **Header Auth** credential with name `Authorization` and value `Bearer <your generated token>`. Assign that **dedicated** credential to **both** the Webhook and HTTP Request nodes. Do not edit an unrelated shared credential. In the n8n credential, the header name must be `Authorization` and the value must contain `Bearer ` followed by the raw token. In `.env` and GitHub Secrets, use only the raw token, without that prefix. The HTTP Request URL defaults to `http://archiver:8788/control` for n8n and the archiver on a private shared Docker network. Configure the shared network locally (for example with an ignored Compose override using the appropriate external network name). If n8n runs directly on the same host instead of inside Docker, use `http://127.0.0.1:8788/control`. To connect separate Compose projects, join a locally configured external network via a local, ignored override file. Example (replace the fictional network name with the existing network):

   ```yaml
   services:
     archiver:
       networks: [default, n8n_private]
   networks:
     n8n_private:
       external: true
       name: example_n8n_default
   ```

   In this topology, set `N8N_API_URL` to the authorized n8n service hostname on that network; the worker's internal control port remains 8788 regardless of the host port. Never publish the worker publicly. Review the workflow, save/publish it, and copy its **production** webhook URL (not the test URL).
5. In this GitHub repository's Settings → Secrets and variables → Actions, create these **repository secrets**:
   - `ARCHIVER_TRIGGER_URL`: the HTTPS **production** webhook URL from step 4, reachable by the GitHub runner.
   - `ARCHIVER_TRIGGER_TOKEN`: the same generated secret, without the Bearer prefix.
   - If the n8n ingress uses Cloudflare Access, set `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET` to an already authorized service token. Both must be set or both omitted. If a Service Auth application covers only `/api/v1/*`, the service token will not automatically authorize a webhook. Add only the exact authorized `/webhook/archive-logs-now` path to the appropriate protected application, retaining the service-token policy and unrelated webhooks/editor rules. Use the actual protected production endpoint; an instance may advertise a separate webhook hostname. Keep Cloudflare Access protection in place; do not make a public unprotected bypass for this endpoint. No new paid resources are required. If a private deployment repository already has the Cloudflare secrets in GitHub, an equivalent pipeline can run there against the same protected webhook. GitHub does not expose saved secret values for copying, and this public project's configuration should remain generic.
6. In GitHub Actions, run **Archive logs now**. The job reports `completed` or `partial` (including scan errors, deferred large records or pending local uploads), actual upload counts, and exits nonzero if the fast pass was not complete. It waits up to eight minutes for the worker and never logs execution contents or sends Telegram notifications. If the job cannot reach the webhook, verify existing Cloudflare Access service-token permissions and n8n Header Auth; do not weaken authentication.

The GitHub workflow also accepts a single newly added `archive-requests/<unique-id>.json` marker on the default `main` branch, containing exactly `{"schemaVersion":1,"action":"scan"}`. This lets an authorized GitHub app trigger a scan using repository access without needing shell access to the Docker host. It cannot change the whitelist, select arbitrary endpoints, execute workflows or upload data to another destination.

### Troubleshooting and local smoke test

Start with a status-only request using a never-issued request ID so authentication can be checked without initiating a scan. A 404 response containing `unknown_request` is expected after a successful authenticated round trip to the worker. A 401 from the worker indicates wrong/missing bearer authentication; a 403 `Authorization data is wrong!` from the n8n webhook indicates its Header Auth check failed. A local success but an external 403 may be the Cloudflare Access path/policy rather than the bearer token. A Cloudflare service token authorized only for `/api/v1/*` does not cover the separate webhook. A 302 may be an Access login redirect; do not follow it or weaken authentication.

A successful bounded manual scan returning zero discovered/uploads and zero pending is valid, but does not prove that the entire historical archive is complete or that n8n still retains an older execution. Check the actual execution file and metadata before drawing conclusions.

On the Docker host with the token loaded in your shell:
```powershell
$id = [guid]::NewGuid().ToString()
$headers = @{ Authorization = "Bearer $token" }
$body = @{ action = "scan"; requestId = $id } | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:8788/control" -Method Post -Headers $headers -ContentType "application/json" -Body $body
$status = @{ action = "status"; requestId = $id } | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:8788/control" -Method Post -Headers $headers -ContentType "application/json" -Body $status
```
Use a fresh request ID for each new request; retries of the same ID are idempotent while status is retained in this worker's memory. A restart loses request status, but never the persistent execution queue/spool.

Run local unit tests with `python -m unittest -v test_archiver.py test_control.py test_archive_now.py`.

## Optional verified source cleanup and large execution logs

The default remains archive-only. To opt in to deleting individual archived **n8n executions**, set these local settings in `.env`:

```dotenv
DELETE_AFTER_ARCHIVE=true
N8N_DELETE_API_KEY=
```

Create a separate n8n API key with the minimum applicable execution delete permission, not a workflow administration key. The regular read key still reads the source metadata. Never commit either key. If the delete key is missing the archiver continues exporting and disables cleanup. Start with `DELETE_AFTER_ARCHIVE=false` to validate normal exports, then opt in.

After each upload the archiver commits the verified archive record to its own SQLite database, verifies the Drive file ID, namespace, workflow/ execution identity, expected folder, exact byte size and MD5 again, confirms the source is terminal and unchanged, and calls the n8n DELETE execution endpoint for **that individual execution ID**. Deletion is verified by an absent source. An uncertain or failed delete is checked before a retry; the verified Drive file is never deleted. The whitelist and exclusions apply to both archive and cleanup. The tool will not delete executions with empty run data, truncation flags, binary data (not backed up by JSON), missing completion/provenance, changed source metadata, missing or different Drive files, credential-redacted archives, or legacy uploads which were not checked by the current redaction contract. Cleanup is opt-in and irreversible from the n8n execution UI; the retained archive is the recovery record. SQLite may reuse freed pages rather than immediately shrink the database; no VACUUM is performed.

n8n 2.45.6 limits display/API execution payloads to 100 MiB by default. To export larger logs, add the following **to the n8n container's environment**, not this archiver container:

```
EXECUTIONS_DATA_MAX_DISPLAY_SIZE=524288000
```

This was an example of a 500 MiB display limit, **not a recommendation to raise it on an active production instance**. A real large API export exhausted the n8n JavaScript heap despite client-side streaming. Keep the normal server limit unless a safe, separately tested export method exists. The archiver now independently checks `jsonSizeBytes` with `includeData=false` before requesting `includeData=true`, using `MAX_API_EXECUTION_MIB=100` by default. Larger/unknown-size records are durably deferred without an automatic retry. This guard reduces risk but does not guarantee peak heap usage for all smaller records. An offline, read-only export path is needed for very large data; never increase heap or threshold blindly. Recreating/restarting n8n interrupts workflows. See [n8n 2.45.6 execution configuration](https://raw.githubusercontent.com/n8n-io/n8n/n8n%402.45.6/packages/%40n8n/config/src/configs/executions.config.ts). The archiver streams the download to disk and validates the whole JSON using a streaming parser; it preserves exact bytes when no recognized credential is present and rejects n8n's `dataTooLargeToDisplay` placeholders without marking them uploaded. Large data must still be retained by n8n and within the configured spool budget.

### Recover one previously archived truncated placeholder

If an older archiver already uploaded a truncation placeholder, and the original execution still exists, stop the worker and queue that ID explicitly after raising the n8n display limit:

```sh
docker compose stop archiver
docker compose run --rm archiver python /app/archiver.py --repair-execution 123456
docker compose up -d --build archiver
```

The repair command changes only the local queue, not n8n or Drive. If the record exceeds the safe API preflight size, it is deferred rather than retried. Once an operator has verified a safe source path/size, `--retry-deferred-execution <id>` while the worker is stopped requeues the exact row; the same preflight still applies. Never bypass it by raising the threshold on production. Rebuild/pull the new archiver before attempting this; a simple stop/start of an old image cannot add the repair command. Keep `DELETE_AFTER_ARCHIVE=false` until the recovered Drive file is verified. If n8n already pruned the execution, the original cannot be recovered from the truncation placeholder. A subsequent scan retries the full download. Replacement at the same Drive ID is allowed only if the existing small file matches the legacy checksum and explicitly contains the n8n truncation flag and same execution/workflow ID. The verified complete archive then replaces the placeholder; if anything fails, no source deletion occurs. Previous complete archives are not requeued or deleted automatically. When cleanup is enabled, a repaired exact and credential-checked full archive may become eligible after verification. A repair requiring redaction is deferred rather than overwriting old history with transformed bytes.


## Credential-safe archives

The worker now checks every download and every pending upload (including spool files queued by older versions). It discovers recognized secret fields, named configuration records (for example `{"name":"PROVIDER_API_KEY","value":"..."}`), authorization headers, bearer/basic text and credential-bearing URL parameters. It replaces these values and their known literal/URL-encoded/base64 echoes with `[REDACTED]`, including dynamic map keys when safe. The bounded streaming parser retains node data, metadata, times and errors; it does not truncate the response. It refuses to upload if redaction or verification is ambiguous, exceeds its bounds, causes duplicate keys, or exceeds the available spool budget. Such rows have status **deferred / REDACTION_UNSAFE**; the n8n source remains untouched, and the worker continues with other records. A deferred redaction needs operator review; do not bypass the filter.

If no recognized secret is found, the exact source bytes are retained. For transformed content, SQLite sets `redacted=1` and `redaction_version=1`, Drive appProperties contains `archiveRepresentation=credential-redacted-v1`, and the verified size/MD5 refers **only to the exported, sanitized bytes**, not the original. The JSON's original execution-size metadata remains provenance, not its exported checksum/size. Redacted files are **never** eligible for n8n source deletion. Older already-uploaded files are not treated as verified by the new contract either. No automatic rewriting, removal, or rotation of historical archives is performed. Such archives can contain old credentials: restrict access and plan credential rotation and verified remediation separately. This filter is a defense-in-depth layer, not a proof that arbitrary unknown/unlabelled or encrypted data is secret-free. Prefer native credential storage and avoid returning secrets into execution data at source.

Deploy on the worker host only (preserves the persistent state/credentials, leaves n8n untouched):
```sh
docker compose stop archiver
git pull --ff-only
docker compose up -d --build archiver
docker compose logs --tail=100 archiver
```
Keep `DELETE_AFTER_ARCHIVE=false`. Confirm the worker is healthy and a later normal archive can be verified before trusting it. A simple stop/start of an old image is not sufficient. Do not roll back to an old raw-export image while secrets may still be present; stop the archiver if necessary. No change to source workflow credentials, API size guard or whitelist is required by this worker update.
