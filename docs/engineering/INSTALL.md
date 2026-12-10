# Installing, running and keeping your data

How to install CipherHorizon on each platform, where it keeps its data, and how to back up, upgrade and
remove it. Downloads are on the [Releases page](https://github.com/offsetsecurity/cipherhorizon/releases);
check them first ([DISTRIBUTION.md](DISTRIBUTION.md#verifying-a-download)).

| Platform | Recommended | Runs as | Data |
|---|---|---|---|
| Debian, Ubuntu | `.deb` package | systemd service, throwaway unprivileged user | `/var/lib/cipherhorizon/` |
| RHEL, Fedora, Rocky, Alma, SUSE | `.rpm` package | systemd service, throwaway unprivileged user | `/var/lib/cipherhorizon/` |
| Windows 10/11, Server 2019+ | zip + `cipherhorizon service install` | Windows service, `LocalService` | `C:\ProgramData\CipherHorizon\` |
| macOS 12+ | tar.gz + launchd agent | your user, at login | `~/Library/Application Support/CipherHorizon/` |
| Any OS with Docker or Podman | container image | non-root (uid 65532), read-only filesystem | the `data` volume |
| Linux with Podman | Quadlet unit | systemd-managed container | the `cipherhorizon-data` volume |
| Just trying it | the binary, `cipherhorizon serve` | you, in a terminal | your per-user folder (below) |

Every option listens on `127.0.0.1:8080` and has sign-in off until you turn it on, so only the machine
itself can reach it. The containers are the exception: they require sign-in from the first start
([below](#containers-docker-and-podman)). To share it, turn sign-in on and serve HTTPS (or put it behind a TLS proxy): see
[Sharing it](#sharing-it-with-other-machines).

### Choosing the port

8080 is only the default. Pick another port with `--port`, or with `CIPHERHORIZON_PORT` where editing the command
line is awkward (containers, services). A flag wins over the variable. `--addr` sets the interface; it can be a host
alone (`--addr 0.0.0.0 --port 9000`).

| How you run it | Another port |
|---|---|
| In a terminal | `cipherhorizon serve --port 9000` (`--port 0` takes any free port and prints it) |
| Linux package (systemd) | `CIPHERHORIZON_OPTS="--port 9000"` in `/etc/cipherhorizon/env`, then `sudo systemctl restart cipherhorizon` |
| Windows service | `cipherhorizon service install --port 9000` (as administrator) |
| Docker / Podman | `-e CIPHERHORIZON_PORT=9000 -p 127.0.0.1:9000:9000` (the health check follows the variable) |
| Compose | `CIPHERHORIZON_PORT` under `environment`, and both sides of `ports` |
| Quadlet | `Environment=CIPHERHORIZON_PORT=9000` and `PublishPort=127.0.0.1:9000:9000` |

If the port is taken, `serve` says so and suggests the next one, for example
`port 8080 is already in use on 127.0.0.1 … Start on another port with --port 8081`.

## Linux: .deb and .rpm

```sh
# Debian / Ubuntu
sudo apt install ./cipherhorizon_0.1.0_amd64.deb
# RHEL / Fedora / Rocky / Alma
sudo dnf install ./cipherhorizon-0.1.0-1.x86_64.rpm

sudo systemctl enable --now cipherhorizon      # start now and at every boot
```

Then open http://127.0.0.1:8080 (from another machine: `ssh -L 8080:127.0.0.1:8080 server`).

| What | Where |
|---|---|
| program | `/usr/bin/cipherhorizon` |
| service | `/usr/lib/systemd/system/cipherhorizon.service` |
| settings | `/etc/cipherhorizon/env` (mode 0600; kept on upgrade) |
| database | `/var/lib/cipherhorizon/cipherhorizon.db` (really `/var/lib/private/cipherhorizon/`) |
| log | `journalctl -u cipherhorizon` |

Change options in `/etc/cipherhorizon/env`, then `sudo systemctl restart cipherhorizon`:

```sh
CIPHERHORIZON_OPTS="--sign-in on"          # the journal prints a one-time setup code for the administrator
CIPHERHORIZON_TOKEN="…"                     # an automation token for scripts (openssl rand -hex 24)
```

The package installs the service but does not start it: a scanner should run because someone chose to
run it. The service runs as a throwaway user created by systemd (`DynamicUser`). It sees the rest of the
filesystem read-only and holds no capabilities. `systemd-analyze security cipherhorizon` rates it 1.5,
"OK".

Other distributions (Arch, Alpine, …): use the container image, or the tar.gz with
[deploy/cipherhorizon.service](../../deploy/cipherhorizon.service) (its header lists the commands).

## Windows

1. Unzip `cipherhorizon_0.1.0_windows_amd64.zip`.
2. Open **PowerShell as administrator** in that folder and run:

```powershell
.\cipherhorizon.exe service install
```

That copies the program to `C:\Program Files\CipherHorizon\`. (The service account cannot read your
Downloads folder, so it cannot run from there.) It then creates `C:\ProgramData\CipherHorizon\`, readable
only by SYSTEM, Administrators and the service. It registers the **CipherHorizon** service: automatic
start at boot (delayed), the low-privilege `LocalService` account, restart after a failure. Then it
starts the service and checks that it stayed up.

| What | Where |
|---|---|
| program | `C:\Program Files\CipherHorizon\cipherhorizon.exe` |
| database | `C:\ProgramData\CipherHorizon\cipherhorizon.db` |
| log | `C:\ProgramData\CipherHorizon\logs\cipherhorizon.log` (rolls over at 10 MB) |

```powershell
cipherhorizon service status                 # no administrator needed
cipherhorizon service stop | start           # administrator
cipherhorizon service uninstall              # administrator; keeps the database
```

Options for the server go after `install`, for example
`.\cipherhorizon.exe service install --sign-in on`. To change them, uninstall and install again; the
data stays. Without the service, `cipherhorizon.exe serve` runs it in that window until you close it.

An automation token (`--token`) is not kept in the service's command line, which any local user can read,
but in the registry key `HKLM\SYSTEM\CurrentControlSet\Services\CipherHorizon\Secrets`, which only SYSTEM,
Administrators and the service can read. A service installed with `--token` by an earlier version had it in
its command line: `service stop` or `service start`, run as administrator, moves it to that key (`service
status` warns until then). Then replace the token (uninstall, then install with a new `--token`), since any
local user could read it until then.

## macOS

```sh
tar -xzf cipherhorizon_0.1.0_darwin_arm64.tar.gz      # darwin_amd64 on Intel
sudo install -m 0755 cipherhorizon /usr/local/bin/cipherhorizon
xattr -d com.apple.quarantine /usr/local/bin/cipherhorizon 2>/dev/null   # downloaded with a browser
```

Run it at login with the launchd agent in
[deploy/net.offsetsecurity.cipherhorizon.plist](../../deploy/net.offsetsecurity.cipherhorizon.plist) (its
header lists the commands). The log goes to `~/Library/Logs/CipherHorizon/cipherhorizon.log`.

## Containers: Docker and Podman

```sh
docker run -d --name cipherhorizon --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -v cipherhorizon-data:/data \
  ghcr.io/offsetsecurity/cipherhorizon:0.10.0
```

Or, from a checkout, `docker compose up -d` ([docker-compose.yml](../../docker-compose.yml): read-only
filesystem, no capabilities, bounded memory and processes). `podman` and `podman compose` take the same
commands.

On Linux servers with Podman, run it under systemd with the Quadlet unit
[deploy/cipherhorizon.container](../../deploy/cipherhorizon.container) (its header lists the commands).

**Sign-in is required.** Inside a container the server listens on 0.0.0.0, where other containers on the
same network and every process on the host can reach it whatever port is published. So images after 0.10.0,
Compose and the Quadlet unit (whatever image tag it pins) start with `--sign-in on`: the first start prints a
one-time setup code for the administrator (`docker logs cipherhorizon`, `docker compose logs cipherhorizon`
or `journalctl -u cipherhorizon`), and Settings cannot turn sign-in off. Images 0.10.0 and earlier, run with
their own command as above, start with sign-in off: add
`serve --addr 0.0.0.0 --plain-http --sign-in on --db /data/cipherhorizon.db` after the image name.

**Podman on Windows and macOS: keep the machine rootless** (Podman's default). The containers run inside
a Linux VM. A *rootful* machine publishes ports with firewall rules inside the VM, which the Windows
(WSL) port relay never sees, so `http://127.0.0.1:8080` does not open even though the container is
healthy. Check and fix it like this:

```sh
podman machine inspect --format '{{.Rootful}}'       # must print false
podman machine stop
podman machine set --rootful=false
podman machine start
```

Images and volumes belong to one mode, so pull or build the image again after switching.

## Where the data lives

Everything the server knows is one SQLite file (plus its `-wal` and `-shm` companions):
- every endpoint and machine;
- every scan result and its history;
- uploaded inventories, systems and accounts.

When `--db` is not given, the server looks in this order:

1. the `CIPHERHORIZON_DB` environment variable;
2. `cipherhorizon.db` in the current folder, if one is there (where versions before 0.1.0 put it, so an
   upgrade finds your history);
3. the per-user data folder:
   - Windows: `%LOCALAPPDATA%\CipherHorizon\`
   - macOS: `~/Library/Application Support/CipherHorizon/`
   - Linux: `~/.local/share/cipherhorizon/`

Services and containers always name the file: `/var/lib/cipherhorizon/`, `C:\ProgramData\CipherHorizon\`
or `/data`. The server prints the path it uses when it starts.

**What is kept.**
- **Scans:** the last 200 per endpoint.
- **Uploaded inventories:** the last 50 per machine, at most 256 MB per machine and 8 GB across all
  machines. An upload past the total is refused rather than deleting another machine's history.
- **Accounts, systems and settings:** until you delete them.

The database runs in WAL mode, so a crash or power cut loses at most the scan in progress, never the
file.

## Backup and restore

Back up while it runs (a consistent copy, readable by its owner only):

```sh
cipherhorizon db backup --db /var/lib/cipherhorizon/cipherhorizon.db /root/cipherhorizon-$(date +%F).db
docker exec cipherhorizon /cipherhorizon db backup --db /data/cipherhorizon.db /data/backup.db
```

On Windows (administrator): `cipherhorizon db backup --db C:\ProgramData\CipherHorizon\cipherhorizon.db D:\backup\ch.db`.

To restore, stop the server, then:

```sh
cipherhorizon db restore --db /var/lib/cipherhorizon/cipherhorizon.db /root/cipherhorizon-2026-10-24.db
docker run --rm -v cipherhorizon-data:/data ghcr.io/offsetsecurity/cipherhorizon:<version> db restore --db /data/cipherhorizon.db /data/backup.db
```

It checks the backup is a sound CipherHorizon database first, refuses while a server is using the database,
and keeps the database it replaces beside it (`cipherhorizon.db.replaced-<time>`, with its `-wal` and `-shm`)
rather than deleting it. Then start the server. `cipherhorizon db check --db FILE` examines any database,
backup or live, without changing it.

## Upgrading

| Installed with | Upgrade by |
|---|---|
| `.deb` / `.rpm` | installing the new package; a running service restarts on the new version |
| Windows service | `service stop`, then copy the new `cipherhorizon.exe` over `C:\Program Files\CipherHorizon\cipherhorizon.exe`, then `service start` |
| container | pulling the new tag, then recreating the container; the volume keeps the data |
| binary | replacing the file |

You can skip versions: any release upgrades straight from any earlier one. Every release is tested
upgrading databases written by each earlier release.

**What happens at start.** The new version upgrades the database itself, the first time it opens it (as
`serve`, or any `db` or `user` command):

1. It takes the database's lock (`cipherhorizon.db.lock`), so it never changes a file another CipherHorizon
   process is using. A second server on the same database is refused, naming the one that holds it. Stop the
   old version before starting the new one; Compose, Quadlet and the packages already do.
2. It checks there is room for a backup, then saves a consistent copy next to the file,
   `cipherhorizon.db.bak-v<schema>-<time>`, keeping the newest three.
3. It applies each change the database lacks, in order, then checks the result.
4. If anything fails, it puts the file back exactly as it was, keeps the failed copy as
   `cipherhorizon.db.failed-upgrade-<time>` and refuses to start, saying why. Your data is never left
   half-upgraded.

**Seeing it before it happens.**

```sh
cipherhorizon db status --db FILE           # schema, what this version would do, backups, history
cipherhorizon db migrate --dry-run --db FILE
```

Run the new version's binary against the file before replacing the old one, or in a throwaway container with the
volume mounted. **Change-controlled sites** can start the server with `--migrate refuse`: it then stops instead of
upgrading, and the upgrade is its own step, `cipherhorizon db migrate --db FILE`.

**Going back.** An older version refuses a database a newer one has upgraded. To go back, stop the server,
restore the backup made before the upgrade (`cipherhorizon db status` lists them) with `cipherhorizon db restore`,
and run the older version. Scans made since the upgrade are not in that backup.

## Removing it

| Installed with | Remove with | The database |
|---|---|---|
| `.deb` | `sudo apt remove cipherhorizon` (`purge` also removes `/etc/cipherhorizon`) | kept in `/var/lib/private/cipherhorizon/` |
| `.rpm` | `sudo dnf remove cipherhorizon` | kept in `/var/lib/private/cipherhorizon/` |
| Windows service | `cipherhorizon service uninstall` | kept in `C:\ProgramData\CipherHorizon\` |
| container | `docker rm -f cipherhorizon` | kept in the volume until `docker volume rm cipherhorizon-data` |

The scan history is never deleted for you. Delete the folder or volume yourself when you no longer want
it.

## Sharing it with other machines

1. Turn sign-in on, either in Settings or with `--sign-in on`. On the first start the server prints a
   one-time setup code for the administrator.
2. Serve HTTPS, either with `--addr 0.0.0.0:8443 --tls-cert … --tls-key …`, or behind a reverse proxy
   with `--plain-http --trusted-proxy <proxy address>`.
   [deploy/compose-caddy.yml](../../deploy/compose-caddy.yml) does this with automatic certificates.

The server refuses to listen beyond loopback over plain HTTP, or without sign-in, unless you say why
(`--plain-http`, `--open-network`).
