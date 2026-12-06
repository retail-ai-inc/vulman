import json
from pathlib import Path
import secrets
import stat
import tempfile
import unittest

from configure_google_oauth import desktop_client, prepare


class GoogleOAuthBuildTests(unittest.TestCase):
    def client(self):
        return {"installed": {"client_id": secrets.token_hex(10) + ".apps.googleusercontent.com", "client_secret": secrets.token_hex(20), "auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": "https://oauth2.googleapis.com/token"}}

    def test_only_application_metadata_is_packaged(self):
        document = self.client()
        document["refresh_token"] = secrets.token_hex(20)
        document["installed"]["private_key"] = secrets.token_hex(20)
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "google.json"
            prepare(json.dumps(document).encode(), destination)
            saved = json.loads(destination.read_text())
            self.assertEqual(set(saved), {"installed"})
            self.assertEqual(set(saved["installed"]), {"client_id", "client_secret", "auth_uri", "token_uri"})
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
            self.assertEqual([file.name for file in destination.parent.iterdir()], ["google.json"])

    def test_invalid_input_preserves_previous_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "google.json"
            prepare(json.dumps(self.client()).encode(), destination)
            before = destination.read_bytes()
            for document in ({"type": "service_account"}, {"installed": {"client_id": "invalid"}}, self.client()):
                if document.get("installed", {}).get("token_uri"):
                    document["installed"]["token_uri"] = "https://example.invalid/token"
                with self.assertRaises(ValueError):
                    prepare(json.dumps(document).encode(), destination)
                self.assertEqual(destination.read_bytes(), before)

    def test_oversized_or_wrong_client_type_is_rejected(self):
        with self.assertRaises(ValueError):
            desktop_client(b" " * (128 * 1024 + 1))
        with self.assertRaises(ValueError):
            desktop_client(json.dumps({"web": self.client()["installed"]}).encode())


if __name__ == "__main__":
    unittest.main()
