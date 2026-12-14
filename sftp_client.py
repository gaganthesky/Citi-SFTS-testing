"""Password-authenticated SFTP transfers with verified SSH host keys."""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
import math
import os
from pathlib import Path
import posixpath
import socket
import stat
import sys
import tempfile
from typing import Iterator

import paramiko
from dotenv import load_dotenv


DEFAULT_HOST = "uat.sftp.firetransfer.citi.com"
DEFAULT_ENV = Path(__file__).resolve().with_name(".env")


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    username: str
    password: str = field(repr=False)
    timeout: float = 15
    fingerprint: str = ""
    known_hosts: Path = field(default_factory=lambda: Path.home() / ".ssh/known_hosts")

    @classmethod
    def from_env(cls, env_file: Path) -> Settings:
        env_file = env_file.expanduser().resolve()
        # Environment variables take precedence. Do not expand ${...} in passwords.
        load_dotenv(env_file, override=False, interpolate=False)
        port = int(os.getenv("SFTP_PORT", "22"))
        timeout = float(os.getenv("SFTP_TIMEOUT", "15"))
        if not 1 <= port <= 65535:
            raise ValueError("SFTP_PORT must be between 1 and 65535.")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("SFTP_TIMEOUT must be a positive, finite number.")
        host = os.getenv("SFTP_HOST", DEFAULT_HOST).strip()
        if not host or "://" in host or "/" in host:
            raise ValueError("SFTP_HOST must be a hostname or IP address, without a URL scheme.")
        fingerprint = os.getenv("SFTP_HOST_KEY_SHA256", "").strip()
        if fingerprint:
            if not fingerprint.startswith("SHA256:"):
                raise ValueError("SFTP_HOST_KEY_SHA256 must start with SHA256:.")
            try:
                digest = base64.b64decode(fingerprint[7:] + "=" * (-len(fingerprint[7:]) % 4), validate=True)
            except ValueError:
                raise ValueError("Invalid SHA256 host key fingerprint.") from None
            if len(digest) != 32:
                raise ValueError("SHA256 host key fingerprint must contain a 32-byte digest.")
            fingerprint = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
        known_hosts = Path(os.getenv("SFTP_KNOWN_HOSTS") or "~/.ssh/known_hosts").expanduser()
        if not known_hosts.is_absolute():
            known_hosts = env_file.parent / known_hosts
        return cls(host, port, os.getenv("SFTP_USERNAME", ""), os.getenv("SFTP_PASSWORD", ""),
                   timeout, fingerprint, known_hosts)


def key_fingerprint(key: paramiko.PKey) -> str:
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


class PinnedHostKey(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected: str):
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        actual = key_fingerprint(key)
        if not hmac.compare_digest(self.expected, actual):
            raise paramiko.SSHException(f"Host key mismatch for {hostname}; connection rejected.")


@contextmanager
def connect(settings: Settings) -> Iterator[paramiko.SFTPClient]:
    if not settings.username or not settings.password:
        raise ValueError("Set SFTP_USERNAME and SFTP_PASSWORD in .env or the environment.")
    with paramiko.SSHClient() as client:
        if settings.fingerprint:
            # A configured fingerprint is the trust source for this connection.
            client.set_missing_host_key_policy(PinnedHostKey(settings.fingerprint))
        else:
            if not settings.known_hosts.is_file():
                raise ValueError("Configure SFTP_HOST_KEY_SHA256 or an existing SFTP_KNOWN_HOSTS file. "
                                 "Obtain the verified host key from your SFTP administrator.")
            client.load_host_keys(str(settings.known_hosts))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        client.connect(
            hostname=settings.host, port=settings.port,
            username=settings.username, password=settings.password,
            timeout=settings.timeout, banner_timeout=settings.timeout,
            auth_timeout=settings.timeout, channel_timeout=settings.timeout,
            allow_agent=False, look_for_keys=False,
        )
        transport = client.get_transport()
        if transport is not None:
            transport.set_keepalive(30)
        with client.open_sftp() as sftp:
            sftp.get_channel().settimeout(settings.timeout)
            yield sftp


def check_network(settings: Settings) -> None:
    """Check DNS/TCP only; no credentials or firewall changes are needed."""
    addresses = sorted({entry[4][0] for entry in socket.getaddrinfo(
        settings.host, settings.port, type=socket.SOCK_STREAM)})
    print(f"DNS: {settings.host} -> {', '.join(addresses)}")
    with socket.create_connection((settings.host, settings.port), timeout=settings.timeout):
        print(f"TCP: {settings.host}:{settings.port} is reachable (authentication not tested).")


def show_host_key(settings: Settings) -> None:
    """Inspect an untrusted key without authenticating or saving it."""
    with socket.create_connection((settings.host, settings.port), timeout=settings.timeout) as sock:
        with paramiko.Transport(sock) as transport:
            transport.start_client(timeout=settings.timeout)
            key = transport.get_remote_server_key()
            print(f"Host: {settings.host}:{settings.port}")
            print(f"Key type: {key.get_name()}")
            print(f"Observed fingerprint: {key_fingerprint(key)}")
            print("Verify this fingerprint with the SFTP administrator before adding it to .env.")


def upload(sftp: paramiko.SFTPClient, local: Path, remote: str, overwrite: bool = False) -> str:
    local = local.expanduser()
    if not local.is_file():
        raise ValueError(f"Local file does not exist: {local}")
    if remote.endswith("/"):
        remote = posixpath.join(remote, local.name)
    # Exclusive creation is checked by the server, avoiding a stat/write race.
    # Explicit overwrites use wb; SFTP has no universal atomic replacement API.
    with local.open("rb") as source, sftp.open(remote, "wb" if overwrite else "wx") as target:
        target.set_pipelined(True)
        while block := source.read(1024 * 1024):
            target.write(block)
    return remote


def download(sftp: paramiko.SFTPClient, remote: str, local: Path, overwrite: bool = False) -> Path:
    local = local.expanduser()
    if local.is_dir():
        name = posixpath.basename(remote)
        if name in ("", ".", ".."):
            raise ValueError("Specify a remote file path.")
        local = local / name
    if local.exists() and not overwrite:
        raise FileExistsError(f"Local file already exists: {local}. Use --overwrite to replace it.")
    # Stage beside the destination so a failed transfer leaves no partial final file.
    descriptor, temporary = tempfile.mkstemp(prefix=".sftp-", dir=local.parent)
    os.close(descriptor)
    try:
        sftp.get(remote, temporary)
        if overwrite:
            os.replace(temporary, local)
        else:
            # Atomic exclusive publication, including if another process created the file.
            os.link(temporary, local)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return local


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--env-file", type=Path, default=DEFAULT_ENV)
    commands = result.add_subparsers(dest="command", required=True)
    commands.add_parser("check-network", help="Check DNS and TCP without authenticating")
    commands.add_parser("host-key", help="Display the unverified SSH fingerprint without authenticating")
    commands.add_parser("test", help="Authenticate and open an SFTP session")
    listing = commands.add_parser("ls", help="List a remote directory")
    listing.add_argument("remote", nargs="?", default=".")
    sending = commands.add_parser("upload", help="Upload one file")
    sending.add_argument("local", type=Path)
    sending.add_argument("remote", help="Remote file path, or directory ending in /")
    sending.add_argument("--overwrite", action="store_true")
    receiving = commands.add_parser("download", help="Download one file")
    receiving.add_argument("remote")
    receiving.add_argument("local", type=Path, help="Local file path or existing directory")
    receiving.add_argument("--overwrite", action="store_true")
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    settings = None
    try:
        settings = Settings.from_env(args.env_file)
        if args.command == "check-network":
            check_network(settings)
        elif args.command == "host-key":
            show_host_key(settings)
        else:
            with connect(settings) as sftp:
                if args.command == "test":
                    print(f"SFTP connected to {settings.host}:{settings.port}; directory: {sftp.normalize('.')}")
                elif args.command == "ls":
                    for entry in sorted(sftp.listdir_attr(args.remote), key=lambda entry: entry.filename):
                        print(f"{stat.filemode(entry.st_mode or 0)} {entry.st_size or 0:>12} {entry.filename}")
                elif args.command == "upload":
                    remote = upload(sftp, args.local, args.remote, args.overwrite)
                    print(f"Uploaded {args.local} -> {remote}")
                elif args.command == "download":
                    local = download(sftp, args.remote, args.local, args.overwrite)
                    print(f"Downloaded {args.remote} -> {local}")
        return 0
    except paramiko.AuthenticationException:
        print("Error: authentication failed. Check the username, password, and account access.", file=sys.stderr)
    except paramiko.BadHostKeyException:
        print("Error: server host key changed. Verify the current key with your SFTP administrator.", file=sys.stderr)
    except socket.gaierror:
        print("Error: hostname could not be resolved. Check DNS and your network/VPN connection.", file=sys.stderr)
    except (OSError, ValueError, EOFError, paramiko.SSHException) as error:
        message = str(error)
        if settings and settings.password:
            message = message.replace(settings.password, "[REDACTED]")
        print(f"Error: {message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
