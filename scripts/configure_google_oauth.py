"""Prepare a public Google Desktop OAuth client for a Vulman build."""

import argparse
import json
import os
from pathlib import Path
import re
import tempfile


CLIENT_FILE = Path(__file__).resolve().parent.parent / "internal/infrastructure/oauth-client/google.json"
ENV_NAME = "VULMAN_GOOGLE_OAUTH_CLIENT_JSON"
MAX_BYTES = 128 * 1024


def desktop_client(data):
    """Keep only application metadata; never embed account tokens or keys."""
    if len(data) > MAX_BYTES:
        raise ValueError("Google Desktop OAuth client JSON must be at most 128 KiB.")
    try:
        installed = json.loads(data)["installed"]
        client_id = installed["client_id"]
        client_secret = installed["client_secret"]
        auth_uri = installed["auth_uri"]
        token_uri = installed["token_uri"]
    except (ValueError, KeyError, TypeError):
        raise ValueError("Choose the JSON downloaded for a Google Desktop app OAuth client.") from None
    if (
        not isinstance(client_id, str)
        or not re.fullmatch(r"[a-zA-Z0-9_-]{6,200}\.apps\.googleusercontent\.com", client_id)
        or not isinstance(client_secret, str)
        or not 0 < len(client_secret) <= 4096
        or auth_uri not in ("https://accounts.google.com/o/oauth2/auth", "https://accounts.google.com/o/oauth2/v2/auth")
        or token_uri != "https://oauth2.googleapis.com/token"
    ):
        raise ValueError("Use a Google Desktop app OAuth client with Google's standard endpoints.")
    return {"installed": {"client_id": client_id, "client_secret": client_secret, "auth_uri": auth_uri, "token_uri": token_uri}}


def prepare(data, destination=CLIENT_FILE):
    client = desktop_client(data)
    destination.parent.mkdir(parents=True, exist_ok=True)
    pending = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent, prefix=".oauth-", delete=False) as file:
            pending = Path(file.name)
            json.dump(client, file, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(pending, destination)
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--file", type=Path, help="Google Desktop OAuth client JSON downloaded by Vulman's maintainer")
    source.add_argument("--from-env", action="store_true", help=f"Read {ENV_NAME} for a release build")
    args = parser.parse_args()
    try:
        if args.file:
            with args.file.open("rb") as file:
                data = file.read(MAX_BYTES + 1)
        else:
            data = os.environ.get(ENV_NAME, "").encode("utf-8")
            if not data:
                print("No application OAuth client supplied; Google sign-in will offer guided setup.")
                return
        prepare(data)
    except (OSError, ValueError):
        parser.exit(1, "Could not prepare Google sign-in. Use a valid Google Desktop OAuth client JSON file.\n")
    print("Google browser sign-in is configured for this build.")


if __name__ == "__main__":
    main()
