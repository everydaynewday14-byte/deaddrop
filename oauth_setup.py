"""One-time SUPERCLAUDE OAuth setup. Run on your own computer, never on Render.

Needs client_secret.json, PROJECT_STATE.md and SESSION_LOG.md in the same folder.
    pip install google-auth-oauthlib google-api-python-client
    python oauth_setup.py
Running it twice creates a second set of folders and files.
"""
import json
import os
from pathlib import Path

from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.http import MediaFileUpload

SCOPES = ["https://www.googleapis.com/auth/drive.file"]
MEMORY_FILES = ("PROJECT_STATE.md", "SESSION_LOG.md")
FOLDER = "application/vnd.google-apps.folder"
OUTPUT = "oauth_PRIVATE.json"


def create(drive, name, parent=None, source=None):
    body = {"name": name}
    if parent:
        body["parents"] = [parent]
    media = None
    if source:
        media = MediaFileUpload(source, mimetype="text/markdown")
    else:
        body["mimeType"] = FOLDER
    return drive.files().create(body=body, media_body=media, fields="id").execute()["id"]


def main():
    missing = [f for f in ("client_secret.json", *MEMORY_FILES) if not Path(f).is_file()]
    if missing:
        raise SystemExit(f"Missing files in this folder: {', '.join(missing)}")

    flow = InstalledAppFlow.from_client_secrets_file("client_secret.json", SCOPES)
    creds = flow.run_local_server(port=0, access_type="offline", prompt="consent")
    drive = build("drive", "v3", credentials=creds)

    root = create(drive, "SUPERCLAUDE_OAuth")
    ids = {name: create(drive, name, root, name) for name in MEMORY_FILES}
    ids["memory_folder"] = root
    ids["artifacts_folder"] = create(drive, "code_artifacts", root)

    result = {
        "GOOGLE_OAUTH_CLIENT_ID": creds.client_id,
        "GOOGLE_OAUTH_CLIENT_SECRET": creds.client_secret,
        "GOOGLE_OAUTH_REFRESH_TOKEN": creds.refresh_token,
        "STATE_FILE_ID": ids["PROJECT_STATE.md"],
        "LOG_FILE_ID": ids["SESSION_LOG.md"],
        "CODE_ROOT_FOLDER_ID": ids["artifacts_folder"],
    }
    fd = os.open(OUTPUT, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(result, handle, indent=2)
    print(f"Done. Values saved to {OUTPUT}. Do not commit or share it.")


if __name__ == "__main__":
    main()
