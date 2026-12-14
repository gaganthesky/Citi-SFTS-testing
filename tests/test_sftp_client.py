import base64
from io import StringIO
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import paramiko

import sftp_client as app


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.key = MagicMock()
        self.key.asbytes.return_value = b"test-host-public-key"

    def settings(self, **changes):
        values = dict(host=app.DEFAULT_HOST, port=22, username="tester", password="secret",
                      fingerprint=app.key_fingerprint(self.key))
        values.update(changes)
        return app.Settings(**values)

    def test_env_preserves_special_password_and_hides_repr(self):
        env = self.root / ".env"
        env.write_text("SFTP_USERNAME=tester\nSFTP_PASSWORD='ab#c ${literal} $x'\n")
        with patch.dict(os.environ, {}, clear=True):
            settings = app.Settings.from_env(env)
        self.assertEqual(settings.password, "ab#c ${literal} $x")
        self.assertNotIn(settings.password, repr(settings))
        self.assertEqual(settings.host, app.DEFAULT_HOST)

    def test_environment_takes_precedence(self):
        env = self.root / ".env"
        env.write_text("SFTP_USERNAME=file-user\n")
        with patch.dict(os.environ, {"SFTP_USERNAME": "environment-user"}, clear=True):
            self.assertEqual(app.Settings.from_env(env).username, "environment-user")

    def test_invalid_configuration(self):
        for variable, value in (("SFTP_PORT", "0"), ("SFTP_PORT", "65536"),
                                ("SFTP_TIMEOUT", "nan"), ("SFTP_TIMEOUT", "-1"),
                                ("SFTP_HOST_KEY_SHA256", "SHA256:invalid")):
            with self.subTest(variable=variable, value=value):
                with patch.dict(os.environ, {variable: value}, clear=True):
                    with self.assertRaises(ValueError):
                        app.Settings.from_env(self.root / ".env")

    def test_relative_known_hosts_path(self):
        with patch.dict(os.environ, {"SFTP_KNOWN_HOSTS": "keys/known_hosts"}, clear=True):
            settings = app.Settings.from_env(self.root / ".env")
        self.assertEqual(settings.known_hosts, self.root / "keys/known_hosts")

    def test_host_key_pin_accepts_match_and_rejects_mismatch(self):
        app.PinnedHostKey(app.key_fingerprint(self.key)).missing_host_key(None, "host", self.key)
        wrong = "SHA256:" + base64.b64encode(b"x" * 32).decode().rstrip("=")
        with self.assertRaises(paramiko.SSHException):
            app.PinnedHostKey(wrong).missing_host_key(None, "host", self.key)

    def test_connection_uses_password_only_and_closes(self):
        with patch.object(app.paramiko, "SSHClient") as factory:
            client = factory.return_value.__enter__.return_value
            sftp = client.open_sftp.return_value.__enter__.return_value
            with app.connect(self.settings()) as actual:
                self.assertIs(actual, sftp)
            kwargs = client.connect.call_args.kwargs
            self.assertEqual(kwargs["password"], "secret")
            self.assertFalse(kwargs["allow_agent"])
            self.assertFalse(kwargs["look_for_keys"])
            self.assertIsInstance(client.set_missing_host_key_policy.call_args.args[0], app.PinnedHostKey)
            client.open_sftp.return_value.__exit__.assert_called_once()
            factory.return_value.__exit__.assert_called_once()

    def test_known_hosts_uses_reject_policy(self):
        known_hosts = self.root / "known_hosts"
        known_hosts.touch()
        with patch.object(app.paramiko, "SSHClient") as factory:
            client = factory.return_value.__enter__.return_value
            with app.connect(self.settings(fingerprint="", known_hosts=known_hosts)):
                pass
            client.load_host_keys.assert_called_once_with(str(known_hosts))
            self.assertIsInstance(client.set_missing_host_key_policy.call_args.args[0], paramiko.RejectPolicy)

    def test_missing_credentials_and_trust_fail_before_connecting(self):
        for settings in (self.settings(password=""),
                         self.settings(fingerprint="", known_hosts=self.root / "missing")):
            with self.subTest(settings=settings), patch.object(app.paramiko, "SSHClient") as factory:
                with self.assertRaises(ValueError), app.connect(settings):
                    pass
                factory.return_value.__enter__.return_value.connect.assert_not_called()

    def test_upload_uses_exclusive_creation_and_directory_filename(self):
        local = self.root / "report.csv"
        local.write_bytes(b"abc,123\n")
        sftp = MagicMock()
        destination = app.upload(sftp, local, "/inbound/")
        self.assertEqual(destination, "/inbound/report.csv")
        sftp.open.assert_called_once_with(destination, "wx")
        sftp.open.return_value.__enter__.return_value.write.assert_called_once_with(b"abc,123\n")

    def test_failed_download_preserves_existing_file_and_cleans_staging(self):
        destination = self.root / "result.csv"
        destination.write_bytes(b"original")
        sftp = MagicMock()

        def fail(remote, temporary):
            Path(temporary).write_bytes(b"partial")
            raise OSError("Disconnected")

        sftp.get.side_effect = fail
        with self.assertRaises(OSError):
            app.download(sftp, "/result.csv", destination, overwrite=True)
        self.assertEqual(destination.read_bytes(), b"original")
        self.assertEqual(list(self.root.glob(".sftp-*")), [])

    def test_download_publishes_into_directory_and_refuses_overwrite(self):
        sftp = MagicMock()
        sftp.get.side_effect = lambda remote, local: Path(local).write_bytes(b"complete")
        destination = app.download(sftp, "/outbound/result.csv", self.root)
        self.assertEqual(destination.read_bytes(), b"complete")
        with self.assertRaises(FileExistsError):
            app.download(sftp, "/outbound/result.csv", destination)
        self.assertEqual(list(self.root.glob(".sftp-*")), [])

    def test_error_redacts_password(self):
        with patch.object(app.Settings, "from_env", return_value=self.settings()), \
             patch.object(app, "connect", side_effect=OSError("Unexpected secret")), \
             patch("sys.stderr", new_callable=StringIO) as stderr:
            self.assertEqual(app.main(["test"]), 1)
        self.assertNotIn("secret", stderr.getvalue())
        self.assertIn("[REDACTED]", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
