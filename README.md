# Citi UAT SFTP client

Python 3.10+ command-line client for uploading, downloading, listing files, and
testing password-based SFTP access to `uat.sftp.firetransfer.citi.com:22`.
This is a client for the existing Citi service, not an SFTP server. It uses SFTP;
the endpoint also advertises SCP, but no SCP client is required.

## Setup

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
chmod 600 .env
```

Edit `.env` and populate `SFTP_USERNAME` and `SFTP_PASSWORD`. Single-quote the
password to preserve special characters, for example `SFTP_PASSWORD='your-password'`.
The `.env` file is excluded from Git. Existing environment variables take precedence
over `.env`; `${...}` substitution is disabled to preserve literal passwords.
By default, the program reads `.env` beside `sftp_client.py`, regardless of the
working directory. Select a different file using `--env-file PATH` before the command.

## Check access and server identity

Start without any whitelisting or firewall changes:

```sh
python sftp_client.py check-network
python sftp_client.py host-key
```

`check-network` tests DNS resolution and a TCP connection to port 22 only.
`host-key` displays an **unverified** SSH fingerprint without sending credentials.
Obtain the expected fingerprint independently from the SFTP administrator and
set `SFTP_HOST_KEY_SHA256=SHA256:...` in `.env` after comparing it. Do not trust a
fingerprint solely because this command displayed it.

Alternatively, configure `SFTP_KNOWN_HOSTS` to an OpenSSH `known_hosts` file
containing a verified key for this host. The default is `~/.ssh/known_hosts`.
For a nonstandard port, the known-hosts entry must use `[hostname]:port`.
A configured SHA256 fingerprint takes precedence over the known-hosts file.
Unknown or mismatched keys are rejected before authentication.

```sh
python sftp_client.py test
python sftp_client.py ls
python sftp_client.py ls /remote/inbound
python sftp_client.py upload ./report.csv /remote/inbound/report.csv
python sftp_client.py upload ./report.csv /remote/inbound/
python sftp_client.py download /remote/outbound/result.csv ./result.csv
python sftp_client.py download /remote/outbound/result.csv ./result.csv --overwrite
```

Replace the example remote paths with the directories granted to your account;
the client does not assume Citi's directory layout or create directories.
Remote paths use `/`, including on Windows. Local destination parent directories
must already exist. An existing local directory receives the remote filename.

Transfers refuse to overwrite existing files unless `--overwrite` is supplied.
Downloads are staged locally and published after completion. Uploads write
directly to the specified remote file, so a failed upload can leave a partial
remote file. An explicit upload overwrite can leave a partial replacement if the
connection fails. Coordinate with the receiving system before retrying or
overwriting a file, especially if it processes uploads automatically.

## Network troubleshooting

The supplied destination IP addresses are:

- `192.193.10.107`
- `192.193.62.107`
- `192.193.34.64`
- `192.193.5.63`

The program uses the hostname and DNS by default; it does not automatically cycle
through these addresses or change firewall rules. If DNS fails, check the host
spelling and the required corporate DNS/VPN. To test a supplied address directly:

```sh
SFTP_HOST=192.193.10.107 python sftp_client.py check-network
```

For an authenticated direct-IP connection, verify that the IP belongs to this
service and use the administrator's fingerprint or a verified known-hosts entry
for that IP. A successful TCP check does not establish authentication or SFTP
authorization. A failed check alone does not prove whitelisting is required.
If access still fails from your intended runtime, ask the network/SFTP team
whether outbound destination access or inbound source-public-IP allowlisting is
needed. No network configuration is changed by this program.

## Tests

```sh
python -m unittest discover -s tests -v
```

Tests run locally without contacting Citi or requiring real credentials.
