"""One-time Google OAuth consent. Run from your own machine, never send secrets in chat."""
import os
from pathlib import Path
from google_auth_oauthlib.flow import InstalledAppFlow
from archiver import SCOPE

directory = Path(os.environ.get("GOOGLE_SECRETS_DIR", "/run/archiver-secrets"))
client = directory / "client_secret.json"
flow = InstalledAppFlow.from_client_secrets_file(str(client), SCOPE)
creds = flow.run_local_server(host="localhost", bind_addr="0.0.0.0", port=8765,
                              open_browser=False, access_type="offline", prompt="consent")
if not creds.refresh_token:
    raise RuntimeError("Google did not return a refresh token. Reauthorize with consent.")
target = directory / "token.json"
tmp = directory / "token.tmp"
with tmp.open("w", encoding="utf-8") as file:
    file.write(creds.to_json())
os.chmod(tmp, 0o600)
tmp.replace(target)
print("OAuth completed; token stored locally.")
