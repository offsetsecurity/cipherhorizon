# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project intends to
follow [Semantic Versioning](https://semver.org/). Until 1.0 (`0.x`) the interfaces (CLI flags, the JSON API,
the CBOM/report/eval schema versions, the database) can change in a minor release; see
[docs/engineering/RELEASING.md](docs/engineering/RELEASING.md#versioning-policy). The first tagged release is
`0.1.0`, a pre-release.

## [Unreleased]

## [0.11.2] - 2026-12-22

### Fixed

- **A CBOM cannot supply its own verdict.** When an imported or uploaded file used CipherHorizon's own
  property to call an algorithm quantum-safe, and CipherHorizon did not recognise that algorithm, the inventory
  believed the file. Only a verdict from a cited rule is shown now.
- **An OID is not overruled by the name beside it.** An algorithm named `SHA-256` but carrying SHA-1's OID was shown
  as quantum-safe; it is now unknown.
- **Certificates in imported CBOMs reach the certificate rules.** When the file named the key `EC` or
  `RSASSA-PKCS1`, the curve `secp256r1` or the signature hash `SHA-1`, the checks for a small key, a broken
  signature hash, a P-256 CA key and a certificate that outlives 2030 could be skipped. For a file already
  imported, withdraw the import and import the file again.
- **Imported algorithms without an OID get their verdict.** A CBOM from another tool that named an algorithm
  `RSA-2048`, `SHA256withRSA`, `EC`, `ECDSA-secp256r1`, `EdDSA` or `AES256-GCM` and gave no OID was shown as
  unknown. Names defined by the CycloneDX cryptography registry, Java's standard names, the RFCs and IANA are now
  understood, when the whole name is one of them; anything else stays unknown. CBOMs already imported are judged
  the new way without importing them again, so the numbers in the inventory can change after the upgrade.
- **More OIDs are recognised:** the SECG curves (such as P-521, 1.3.132.0.35), the Brainpool curves, the PKCS #3
  identifier CBOMkit writes for Diffie-Hellman, and OIDs written with `oid:` or `urn:oid:` in front.
- **A hybrid is not judged by one of its parts.** `X25519MLKEM768` listed with X25519's OID is quantum-safe, not
  quantum-vulnerable, and a hybrid that is described only by one part is unknown.

## [0.11.1] - 2026-12-22

### Fixed

- **The report of a host with no findings opens.** When a scan of an SSH server or TLS endpoint had
  nothing at all to report (every check passed and its keys are post-quantum, for example), the Summary,
  Configuration and Weaknesses tabs were blank and the page said "ev.findings is null". Results already stored
  open too, without a new scan. In the API and in `--json` output such an evaluation now has
  `"findings": []`, not `null`. Thanks to @jeskko for the report ([#86](https://github.com/offsetsecurity/cipherhorizon/issues/86)).

### Changed

- **The release page says which file to download.** Its notes open with a table: the file for Windows, Debian and
  Ubuntu, Red Hat and Fedora, other Linux, Macs with Apple silicon or Intel, and the command for Docker or Podman.
  The collector, the inventory scripts and the files for checking a download are said to be optional.
- **One SBOM file.** The software bills of materials come as one file, `cipherhorizon_<version>_sboms.zip`, with
  the same SPDX JSON document per archive and package inside, instead of a `.sbom.json` beside every download.
  The release page lists 22 files instead of 37.
- **Every download is tried before a release is published:** on Linux, Windows and macOS, each on Intel/AMD and
  on Arm, the program starts, the server answers over HTTPS, a TLS and an SSH scan complete and the collector
  writes its CBOM; the Linux packages install and remove on Debian and Red Hat for both architectures.

## [0.11.0] - 2026-12-16

### Added

- **The end of ECDSA P-256 CA keys.** Windows plans to stop trusting ECDSA P-256 root certificates from
  23 February 2027. Chrome, Microsoft Edge and Apple plan to stop trusting any chain with an ECDSA P-256 CA key,
  intermediate or root, from 15 March 2027. A new finding, `CERT.CA-KEY-POLICY`, names the CA with that key, who
  plans to stop trusting it, and the days left: medium before the first date that applies, high from it. The site's
  own key is not covered. The fix it gives follows Chrome and Edge: ideally ECDSA P-384, or RSA 3072 or 4096
  (CNSA 1.0). The Chrome store's trust verdict changes on Chrome's date. In the client simulation, Chrome, Edge,
  Safari 26 and the Windows clients each note the day they are set to stop connecting, and fail from that day. CA
  certificates with a P-256 key found on hosts and in files are flagged too: medium for a root in the Chrome store,
  low for any other CA, which may be private. The dates come from the policy catalog, which now also lists Mozilla's
  post: Mozilla is evaluating a move away from P-256 but has set no date, so no rule rests on it. See
  [docs/methodology.md](docs/methodology.md).

### Security

- Built with Go 1.27.5 (GO-2026-7038 in the standard library's `encoding/json`; GO-2026-7049, GO-2026-7051 and
  GO-2026-7052 in `net/http`; all fixed in Go 1.27.5).
- **Sign-in under concurrent requests.** Sign-in attempts for one account are now decided one at a time, and the
  per-address limits check and count an attempt in one step, so a burst of requests sent at once can no longer get
  past the five-failure account lock or the per-address limits. The same counting covers the setup code, password
  changes and the password confirmation for turning sign-in off. `SECURITY.md` now states the real limits.
- **Windows service token.** `service install --token` keeps the token in the registry key
  `HKLM\SYSTEM\CurrentControlSet\Services\CipherHorizon\Secrets`, which only SYSTEM, Administrators and the
  service can read, instead of in the service's command line, which any local user can read. On a service
  installed by an earlier version, `service stop` or `service start`, run as administrator, moves the token there;
  `service status` warns until then, and the token should be replaced afterwards. The command line keeps
  `--token-from-registry` in its place, so the service never runs without its token, even under an older program.
- **Inventory script.** The Linux script runs every query from `/`, runs Python isolated (`-I`) and runs `go version`
  with `GOTOOLCHAIN=local`, so nothing in the folder it is started from can change what runs. Engine 3.0.1.
- **Secrets in host inventory.** Signatures no longer collect password, passphrase and similar settings (Dovecot,
  PostgreSQL, Postfix, MySQL, BIND), and the server withholds the value of a setting named as a password,
  passphrase, secret or private key in an uploaded facts file, so a file from an older script cannot store one
  either. Signature database 2026.11.22.
- **Verified means a check saw it.** A fix, renewal or SSH baseline is recorded as met only when a scan's check
  actually ran: a scan that saw no certificate, could not read an advertised host key or could not read the RSA host
  key no longer verifies anything. A renewal must be shown on every endpoint that ever served the old certificate,
  including ones added later; one deleted since reads *not verifiable*.
- **Scan targets.** A scan target must be an IP address without a zone or a valid host name everywhere (CLI, MCP tools
  and server), as the web API already required, and a scope domain matches only host names. The HSTS request refuses
  a host with control characters.
- **Hostile scanned servers.** Certificate chains are cut to 16 certificates before analysis. The weak-key tests stop
  when a scan is cancelled or times out, and RSA keys over 16384 bits (more than OpenSSL accepts) are neither tested
  nor used to check signatures; when a served key is left untested the `KEY.*` checks read *not checked*. The CRL
  cache has a 128 MiB budget by retained size. A certificate the server has not proved it holds the key of
  (`keyUnproven` in the report: seen only in a raw flight, or in a handshake that failed before the server signed
  anything) never joins a system on its own and raises the shared-key DROWN finding at Low. A server that requires
  a client certificate refuses the scanner only after it has signed its key exchange in TLS 1.3 or TLS 1.2 ECDHE,
  so its certificates read proven; behind a TLS 1.2 RSA key exchange they read unproven.
- **Work an input can cause is bounded.** PDF line wrapping, merging observations into the evidence graph,
  certificate path building, the problem list of a systems CSV import and the root-store changes on the
  certificate list no longer grow faster than their input.
- **Imports** (CycloneDX upload and host ingest) refuse a number longer than 64 characters or with an exponent
  outside ±400, before the schema is checked.
- **MCP.** Ad-hoc `tls_scan` and `ssh_scan` calls share a limit on scans at once (`serve`: its
  `--max-concurrent-scans`, default 2; `cipherhorizon mcp`: 2) and run for at most 10 minutes; `domain_find` runs
  one at a time. A call over the limit waits.
- **Restoring a database** (`db restore`, and the restore after a failed upgrade) writes through a file it creates
  itself, never through a link left in the data folder.

### Changed

- An SSH scan that could not read an advertised host key now ends incomplete (exit 2), including servers that offer
  only key exchanges the scanner does not carry out. `--fail-on baseline` also fails a server that could not be
  judged.
- Checks under an inconclusive report section read *not checked* instead of *not found*.
- `tls scan`, `ssh scan` and the MCP scan tools refuse zoned IPv6 addresses and non-ASCII host names (use the
  `xn--` form), which the web API already refused.
- `GET /api/v1/systems/{id}/observations` returns at most 1,000 rows per request. When more exist, the
  `X-Next-After` header gives the id to pass as `after=` for the next page; `limit=` asks for fewer.
- Releases in the `0.x` series are no longer flagged "Pre-release" on GitHub. From this release on they are
  "Latest", and the container image gets the `latest` and `<major>.<minor>` tags. Only release candidates
  (`-rc.N`) are pre-releases. `0.x` can still change options and the API at a minor release.
- Dependencies: `modernc.org/sqlite` 1.64.0 and the MCP Go SDK 1.9.0; the GitHub Actions used by CI and releases
  (`setup-go` 7.1.0, CodeQL 4.39.5, `cosign-installer` 4.1.4, `sbom-action` 0.24.4, `docker/login-action` 4.8.0,
  `dependency-review-action` 5.0.1).

### Fixed

- A fix's page no longer shows the word "null" under its cards once the fix is *Fixed* or *Closed*. The Overview
  no longer shows it either when no endpoint has been judged against a standard yet, for example before the
  first scan finishes, and neither does a chart tooltip that has no second line or hint.
- A fix for a missing or weak HSTS header is verified only by a scan that read an HTTP response, never by one whose
  HTTP request went unanswered or that found the service not answering with HTTP. An HTTP request that times out
  or is reset before a byte comes back now leaves the HTTP section *inconclusive*, as a failed connection does,
  instead of *not applicable*; a service that answers with something else, or closes the connection without a
  word, is still not HTTP.

### Upgrade notes

- Evaluations move to `eval/19` (0.10.0 made `eval/17`): the latest stored scans are evaluated again on upgrade.
- Migration 21 adds the table `work_endpoints`, the endpoints each certificate renewal must be shown on, filled once
  from existing scan observations: one query, quick.
- The graph projection version changes, so the first start rebuilds the derived graph from stored reports and runs
  correlation again; on a large database this takes as long as a rebuild.
- **Windows service with `--token`:** upgrade as documented (as administrator: `service stop`, copy the program,
  `service start`), which moves the token into the registry, then replace it: uninstall, and install with a new
  `--token`. To go back to 0.10.0 or earlier, uninstall and install the older version with `--token`; the older
  program refuses the service's new command line.

## [0.10.0] - 2026-11-18

### Added

- **Fixes: assign once, the scans do the rest.** A new page lists what your scans found, most serious first, one
  line per endpoint. Press *Assign*, say who will fix it and by when, optionally paste a link to your own ticket,
  and that is all: every scan after that checks it. The fix reads *Not fixed yet* until a scan shows the problem
  gone, then *Fixed* with the date, and it moves to *Came back* at the top of the page if a later scan finds the
  problem again. Nobody can mark a fix as done by hand. A progress line counts the endpoints that keep today's
  traffic safe from later decryption, out of those scanned. *Put on hold* takes a reason and a date within a year.
  *Assign* is also on an endpoint's page, beside a finding and on a certificate. An endpoint with a fix assigned is
  scanned every day. See [docs/fixes.md](docs/fixes.md) and the walkthrough
  [docs/lifecycle-walkthrough.md](docs/lifecycle-walkthrough.md).
- **Renewals.** Every certificate your scanned endpoints serve, by the date it runs out, with who has each
  renewal. A renewal is done when a scan sees a certificate issued after the old one on every endpoint that served
  it. A certificate that changed with nobody assigned is listed until someone says it was expected. A certificate's
  page records its owner and how it is renewed.
- **Being told.** An administrator can set a webhook (*Settings, Notifications*) and the server sends each event
  once: a fix came back, a fix is overdue, a certificate runs out within 30 days (high within 7), a certificate
  changed with nobody assigned. JSON signed with HMAC-SHA256, or a chat message in the shape Slack and Teams
  incoming webhooks document (not tested against either service). The secret is the name of an environment
  variable, never stored; the webhook address is stored and obeys the scanner's address rules. This is the first
  time the server makes an outbound connection that is not a scan or a lookup you turned on, and only after an
  administrator sets the address. `serve --monitor-every` (default 15 minutes) and `--public-url`.
- **A record for auditors.** *Fixes* downloads every fix with its history from the audit log and a check computed
  again at export.
- **Integrations.** *Settings, Integrations* lists what this server can talk to: the scanner and the webhook are
  available; connectors that issue or deploy certificates or open tickets are listed as planned (ADR-0023).
- **Workflows in the API.** Underneath, a fix is a piece of work on a workflow. The API also offers workflows of
  your own with stages, approvals by a second signed-in person and prerequisites (`/api/v1/work`,
  `/api/v1/workflows`; ADR-0021). They are not in the web interface.
- **Policy catalog.** The standards documents and dated milestones the product acts on (NIST IR 8547's 2030 and
  2035 dates, the federal dates it quotes, FIPS 203/204/205, the drafts that are not final yet) are now data with
  status, date, address and provenance, served at `/api/v1/policy/catalog` (ADR-0022).

### Changed

- **A certificate valid until a day in 2035 outlives the 2030 deprecation, not the 2035 disallowance.** NIST IR
  8547 disallows quantum-vulnerable keys *after* 2035; the certificate check started that at 1 January 2035, so a
  certificate ending during 2035 was reported high instead of medium. The dates now come from the policy catalog.

### Upgrade notes

- Schema 19 → 20: adds the tables `workflows`, `work_items`, `work_deps`, `certificate_lifecycle` and
  `notifications`. Nothing existing is changed; the upgrade takes under a second.

## [0.9.0] - 2026-11-17

### Added

- **`tls scan --public`: public addresses only.** For a scanner that runs targets other people name. Every
  target's address, or every address its name resolves to, is checked before the first connection and again on
  each connection. Loopback, private, carrier-NAT, link-local, unique-local, multicast, documentation, benchmark,
  reserved and cloud-metadata addresses are refused, and an IPv6 address that carries an IPv4 one is judged by the
  address inside it. A refusal exits 1 with nothing on stdout and one stderr line that starts
  `cipherhorizon: target address is not allowed`. Without the flag nothing changes.
- **`tls scan --connect-to ADDRESS`: scan a name at a chosen address.** The scan connects to that address, sends
  the target's host name as the server name, judges the certificate against the name, and makes no name lookup.
  One target, which must be a host name. With `--public` the address is checked first.
- **`tls cbom --from FILE`: the CBOM of a saved scan.** Reads what `tls scan --json` printed for one target (a
  file, or `-` for stdin) and writes the same CycloneDX CBOM as `tls scan --cbom`, without connecting anywhere.
  `--spec 1.7|1.6` as on the scan. Exit 2 when the saved report is marked incomplete.
- `cipherhorizon tls -h` prints the `tls` commands and exits 0.
- **Find from a domain.** Give a domain and CipherHorizon lists the host names under it, resolves each, and
  tries ports 443, 8443 and 22 (and 25 on the domain's mail servers) with one connection. The result is a list
  to review: which place reported each name, what answers, what is hosted elsewhere, what no longer resolves,
  and what the search could not see. Nothing is added or scanned until you choose names; each then becomes one
  endpoint per port that answered, tagged with the domain. A second search of a domain marks what is new.
  It looks in the certificates and endpoints already held, the domain's DNS records, about 1,600 common labels
  (with wildcard zones detected), a list you paste, and, only after an administrator turns it on in Settings,
  the Certificate Transparency logs through crt.sh, which sends the domain name to that service. A search
  obeys `--scan-allow`. On **TLS endpoints** and **SSH servers**; `cipherhorizon find DOMAIN` on the command
  line; `/api/v1/discoveries` in the API; `domain_find` for assistants. See [docs/domains.md](docs/domains.md).
  Under wildcard DNS, where every name under the domain resolves, names that resolve only to that shared address
  are marked, left out of *Answering*, not chosen for you, and left out of `find`'s output unless `--all`: a
  certificate naming thousands of hosts no longer looks like thousands of live sites.

### Changed

- **Paste a list takes 20,000 lines.** The limit was 1,000, too few for the host names under a large
  organisation's domain. The request may be up to 4 MiB, the result lists the lines that need attention first
  and draws at most 200 rows, and adding and queueing a long list is no longer cut off after a minute.

### Upgrade notes

- Schema 17 → 19: adds the tables `discoveries` and `discovery_names` (step 19 adds its `wildcard` column),
  and an index on `assets(host)`. Nothing existing is changed; the upgrade takes under a second, a little longer
  with tens of thousands of endpoints.

### Security

- Built with Go 1.27.4 (GO-2026-6859, in the standard library's `net/http`; fixed in Go 1.27.4).

## [0.8.0] - 2026-11-10

### Added

- **Weak-key tests on every served key.** A scan now tests the public key of each certificate the server sends, and
  each SSH host key, for the ways a key can be broken from its public half alone: an elliptic-curve private key
  small enough to find by search (as in the 2026 eMudhra CA keys; the finding states the key), an RSA modulus with
  a small factor, RSA primes close enough for Fermat's method, and the ROCA defect of Infineon's RSALib. Four new
  checks for TLS (`KEY.*`) and four for SSH (`SSH.HOSTKEY-*`). A positive is a proof, except ROCA, which is the
  published fingerprint.
- **Session resumption and 0-RTT.** A TLS scan completes one more handshake per version, keeps the session ticket
  and connects again with it. The report says whether the server issues tickets, how long they say they live,
  whether a second connection resumes, and whether the TLS 1.3 tickets allow early data. No early data is sent:
  the allowance is read from the ticket. Two new checks (`FEAT.EARLY-DATA`, `FEAT.TICKET-LIFETIME`), three tiles on
  the Configuration tab, and nine standards clauses that were *not assessed* now have verdicts: RFC 9325 §3.4
  (ticket validity, resumption with a key exchange) and §3.10 (early data); NIST SP 800-52 Rev. 2 §3.4.3.2 and §3.6
  (no 0-RTT); BSI TR-02102-2 §3.4.1 (pre-shared key mode, no 0-RTT); ANSSI R20 (tickets of 24 hours at most), R21
  and R23.
- The Overview's status band has a **Standards** figure: how many of the published standards every endpoint they
  judge meets. It opens the panel with each one.
- Help lists the dates behind the readiness scale, and its standards catalogue has a contents line that stays in
  view.

### Changed

- **NIST IR 8547 is cited as the final publication** (October 2026), not the 2024 draft, in findings, the CBOM, the
  PDF and Help. The dates are unchanged; Help adds the federal dates of Executive Order 14412 and OMB M-26-15.
- The evaluation is `eval/17`. A scan stored by an earlier version shows the new checks as *not checked* until the
  endpoint is scanned again.
- On an endpoint's Summary the *By area* tiles fold under one line when the standards card is shown; below 1000 px
  the endpoint lists show the standards count under the readiness level in place of a column.

## [0.7.0] - 2026-11-10

### Added

- **An MCP server (PRD-020).** `cipherhorizon mcp` speaks the Model Context Protocol (revision 2026-07-28,
  through the official Go SDK) so an assistant such as Claude Desktop, Claude Code, Cursor or VS Code can use
  CipherHorizon: `tls_scan` and `ssh_scan` run the same probe and judgement as the scan commands and return
  the verdict text beside a structured summary (readiness, hygiene or baseline, standards, what to fix first,
  findings); with `--server URL`, the fleet of a running CipherHorizon is offered through its API
  (`fleet_summary`, `endpoints_list`, `endpoint_get`, `endpoint_add`, `scan_start`, `scan_get`,
  `findings_list`, `standards_summary`, `machines_list`, `machine_get`, `inventory_summary`, `cbom_get`).
  The standards clause by clause, the SSH baselines, the simulated clients and the readiness scale are
  resources; `assess_endpoint` and `fleet_review` are prompts. Stdio by default; `--listen` serves stateless
  Streamable HTTP with a bearer key. The assistant is treated as an untrusted caller: `--scan-allow` applies
  the server's scan guard to ad-hoc scans, `--read-only` removes every tool that changes the server,
  `--no-scan` removes the scan tools. `docs/mcp.md` has the client configurations.
- `serve --mcp` serves the same at `/mcp` on the web server, behind its sign-in or token; each tool call is an
  API call made as the caller, so roles and the activity log apply unchanged. `--mcp-scan` adds the ad-hoc
  scan tools there.

### Changed

- The container image no longer gets a `latest` tag on a `0.x` release (`DISTRIBUTION.md` promised none
  before 1.0; the image-tagging step's default added one anyway).
- `SECURITY.md` names GitHub private vulnerability reporting as the channel; the placeholder address is gone.
- Dependencies: `go.yaml.in/yaml/v3` 3.0.6 and `modernc.org/sqlite` 1.61.1.

### Fixed

- **The report page counted checks that did not run.** It said "64 checks run" where `tls scan` said "60 run"
  for the same scan: the page's figure included the checks that could not run and those that do not apply to the
  service. The Summary, the Weaknesses tab and the PDF now count a check as run only when it gave a result, and
  say the rest beside the figure ("4 more could not run").
- **The Inventory's *Replace first* list mixed in a certificate's name and counted fallbacks.** It ranked keys
  with algorithms, and a key is named by its certificate, so a host name appeared among the algorithms; the list
  is now algorithms only (the key's algorithm has its own row). And an endpoint that accepts a quantum-safe key
  exchange such as X25519MLKEM768 no longer counts against the classical group it keeps for older clients: the
  row counts the endpoints with nothing quantum-safe, and notes the others as "fallback on N more".

## [0.6.1] - 2026-11-09

### Changed

- **The README is shorter and current.** New screenshots from 0.6.0, taken from the demo servers, with the
  machine page and the Inventory among them; the Docker quick start runs the published image and no longer needs
  a checkout; the check counts are the product's (over 60 for TLS, 19 for SSH); the documentation table lists the
  standards, client, CBOM model and reference data pages. The site pages carry the same counts.
- `scripts/prepare-release.sh` sets the container image version the README and the install guide show, so they
  cannot fall behind a release again (the install guide still said 0.4.0).
- `testing/e2e/screenshots.mjs` uploads a demo machine and takes only the images the README shows.
- CI runs on every pull request, documentation-only ones included: `main` requires its checks, so a pull
  request that changed only Markdown (a release cut, for one) could not be merged.

### Fixed

- **The Inventory listed a machine's configuration records as protocol versions.** "nginx TLS configuration" and
  the SSH server's policy appeared under *Protocol versions* with a "current" badge. That list is now the protocol
  versions seen in use; configuration stays on the machine's page and in the CBOM.
- The readiness trend no longer sizes an allocation from the request's `days` (it was already bounded to 366; the
  code scanning alert `go/uncontrolled-allocation-size` could not see the bound).
- Two control bytes left in interface source files by an editing tool: a backspace where a regular expression
  meant a word boundary (so a TLS report could say finite-field DH was "not offered" when a DH suite was
  accepted but its prime was not recorded), and a NUL used as a separator, which made Git treat
  the machine page's source as a binary file.

### Removed

- `docs/engineering/RELEASE-PLAN-0.4.1-0.5.0.md`, a finished internal plan, moved to internal product
  documentation; four screenshots no page used.


## [0.6.0] - 2026-11-09

### Added

- **The host inventory, done properly** (PRD-019, internal;
  [ADR-0020](docs/decisions/ADR-0020-engine-queries.md)). The inventory scripts, version 3, gather what a
  migration needs to know about a machine, not a package list and a few registry values: the platform's state
  (FIPS mode, Secure Boot, TPM, BitLocker or LUKS, virtualisation-based security, crypto policy, kernel and CPU
  instructions); what the installed OpenSSL and OpenSSH *can* do (ML-KEM, ML-DSA, the hybrid key exchanges);
  the SSH server's policy as written *and* as `sshd -T` reports it, host key sizes and fingerprints; the TLS
  settings of nginx, Apache, HAProxy, Postfix, Dovecot, Exim, PostgreSQL, MySQL, OpenLDAP, Samba, BIND,
  Kubernetes, stunnel, systemd-resolved and chrony; Windows Schannel's *effective* cipher suites and curves, .NET,
  WinHTTP and WinINet TLS, RDP, Kerberos, NTLM, SMB, Netlogon and LDAP signing, BitLocker and EFS policy; Java
  installs, trust stores and `java.security` policy; runtimes (Python, Node, Go, Ruby, PHP, .NET, Java, curl,
  GnuPG) with the TLS library each runs with; which provider holds each personal certificate's private key (TPM,
  software, smart card); HTTP.sys, IIS and WinRM TLS bindings; and **every listening service with the
  cryptographic libraries loaded into it** (what is running with which cryptography). 138 signatures (from 16),
  each with its area and whether it needs administrator or root rights.
- **Two engine capabilities.** `query` runs one of a fixed table of read-only queries written in the engine
  itself; a signature can only pick an id, never write a command (ADR-0020). `listeners` lists sockets with
  their process, executable and loaded crypto libraries. Facts format version 3; versions 1 and 2 still upload.
- **The machine page reads by meaning.** Platform and policy as status tiles; services listening with their
  crypto stack; configuration by area (TLS stacks, SSH, servers, VPN, authentication, keys and certificates)
  with every setting in words; software, libraries and runtimes with their crypto backend; coverage says which
  signatures were not present on the machine. The Inventory page lists every signature by area with where it
  looks, how, why, and which need elevated rights, and the fixed queries each engine can run.
- `GET /api/v1/collector/signatures` carries `areas`, `capabilities` and `queries` beside the signatures; each
  signature carries `area` and, when elevated rights matter, `needs`.

### Changed

- The scripts' promise is now exact: on Windows the engine starts no program other than Windows' own
  `certutil.exe`, `netsh.exe` and `ssh.exe`, by full path, with fixed read-only arguments; on Linux the engine
  runs the machine's own query tools with fixed arguments and a timeout. Nothing is installed or changed.
- Linux certificate collection also reads locally added trust anchors, Kubernetes, container, VPN, directory and
  Samba folders; the package filter covers servers, runtimes, PKCS#11 and TPM tools. Windows certificate
  collection adds the Disallowed, Remote Desktop and WebHosting stores.

### Removed

- **Internal documents are no longer in this repository.** Product requirements, design and UX reviews, QA
  reports, audits, strategy, launch and programme records (`docs/product`, `docs/program`, `docs/strategy`,
  `docs/audit`, `docs/launch`, `docs/host-discovery`) moved to internal product documentation. Decision records
  and this changelog now name them ("PRD-019, internal") instead of linking. The requirements traceability
  matrix stays, at `docs/engineering/RTM.md`, and still fails the build when a test it cites is deleted.

### Upgrade notes

- No database migration. Upload a fresh inventory with the version 3 scripts to see the new sections; earlier
  uploads keep showing what they had.

## [0.5.1] - 2026-11-08

### Changed

- **Scan options live in Settings.** The HTTP check (HSTS), CRL lookups and whether CRL lookups may reach private
  addresses are set under **Settings → Scanning** and apply to the next scan, no restart. The command-line flags
  (`--http-checks`, `--revocation`, `--revocation-private`) now set the starting values only; Settings says when it
  has overridden them and can hand back to the command line. `GET /api/v1/settings` carries the effective
  configuration under `scanning`; `PUT /api/v1/settings/scanning` changes it (administrators, audited).
- **Findings and Weaknesses read as facts, not paragraphs.** A finding's sources are a row of chips (the short
  name shown, the full title on hover) instead of a list; on the Findings page each place is a row with what was
  seen beside it, no disclosure to open; on a report's Weaknesses tab the detail is a Seen / Why it matters / Fix
  grid. The same chips replace the source lists everywhere.
- **L4 means a post-quantum certificate a client actually gets.** A server that holds an ML-DSA key but presents
  it only to clients that offer ML-DSA, serving ECDSA or RSA to everyone else, was L4; it is now **L3** with the
  authentication dimension *post-quantum available*, the Summary saying why, and the Certificate tile saying the
  ML-DSA key is held and what the shown certificate is. The scale now treats authentication as it treats key
  exchange: available is not negotiated. Evaluation version `eval/16`; stored results are re-evaluated at launch,
  so such endpoints move from L4 to L3.

## [0.5.0] - 2026-11-08

### Added

- **Published standards, clause by clause** (PRD-017 (internal)). Every scan is judged
  against the published standards the program carries, from the facts the findings already rest on: for TLS,
  RFC 9325 (BCP 195), NIST SP 800-52 Rev. 2, BSI TR-02102-2 (2026-01), the ANSSI TLS guide v1.2, Mozilla Server
  Side TLS 6.0 (Modern and Intermediate), PCI DSS v4.0.1 Requirement 4.2.1 and the CNSA 2.0 TLS profile; for
  SSH, BSI TR-02102-4 (2026-01) and the CNSA 2.0 SSH profile. Each clause carries the document's own section
  number, whether it is binding or a recommendation, its status on this endpoint (met, not met, not assessed,
  does not apply) and what the scan saw. A standard is met when no binding clause fails; a clause the scan holds
  no evidence for is never counted as met. BSI's "use up to" years are applied on the day of evaluation.
  - A **Standards** tab on every TLS and SSH report (with a CSV checklist per standard), a verdict strip on the
    Summary, a Standards column and `?standard=ID&meets=0|1` filter on the endpoint lists, a Standards panel
    on the Overview, a page in the PDF reports, `standards_met` and `standards_not_met` columns in the CSV
    export, and a Help topic.
  - `cipherhorizon tls standards` and `ssh standards` list the clauses; `tls scan` and `ssh scan` print the
    verdicts (`--details` every clause) and take `--fail-on standard=ID`.
  - API: `GET /api/v1/standards` (the catalogue), `GET /api/v1/standards/summary` (the fleet), and
    `standards[]` on every evaluation. Evaluation version `eval/15` (with the client simulation below); stored results are re-evaluated at launch.
  - Standards are transcribed from the documents themselves (`docs/standards.md` names each edition and what a
    network scan cannot assess). They are the documents' judgements, not this product's: the readiness level
    and the TLS hygiene score are unchanged.
- **Client simulation** (PRD-018 (internal)). Every TLS report has a **Clients**
  tab: what each of two dozen named clients (current Chrome, Edge, Firefox and Safari; Android 14, 10, 7 and 4.4;
  Java 21, 11, 8, 7 and 6; OpenSSL 3.5, 3.0, 1.1.1 and 1.0.2; Go; Windows 11 and 10 Schannel; IE 11 on Windows 7
  and IE 8 on XP) would negotiate with the server: version, cipher suite, key-exchange group, forward secrecy and
  post-quantum key exchange, or why it cannot connect. Computed from what the scan enumerated and each client's
  published defaults; nothing is sent. Also on the Summary, in the PDF, on the CLI (a `Clients` block; `--details`
  the full table) and in the evaluation (`clients[]`). The profiles and their sources: `docs/clients.md`.
- **Mozilla OneCRL in the distrust list** (CRYPTO-REVIEW-004 P3). Mozilla's list of CA certificates Firefox
  refuses is bundled: 9 blocked keys and 1,253 CA certificates revoked by issuer and serial number (snapshot
  2026-11-04). A served certificate on it raises `CERT.DISTRUSTED-KEY` (high, "which Mozilla has blocked
  (Mozilla OneCRL, date)", with the Bugzilla link), and the chain is still evaluated. It changes only the Mozilla
  store's verdict: Chrome and the other programs keep their own lists. Keys the hand-written list already explains
  keep that entry.
- **Weekly reference-data refresh.** `scripts/refresh-refdata.sh` and the `refdata` workflow regenerate the root
  stores, CT log list and OneCRL every Monday and propose a pull request when something other than the dates
  changed. The generator now fails when Go's `crypto/x509` distrusts a key the bundled lists do not have.
- **Old root stores are said beside the trust verdict.** Root stores, the CT log list and OneCRL count as old after
  30 days (other lists after 180). The certificate tile, the certificate chain and `tls scan` then say "Stores N days
  old" and ask you to upgrade. It is not a finding and does not change the endpoint's score.

### Upgrade notes

- Schema 17 adds one text column (`scans.standards`) holding each scan's verdicts as a small JSON object. The
  step is instant; nothing is rewritten. The server then re-evaluates every endpoint's latest scan with
  `eval/15` at launch, as it does after any rule change (a few seconds for a few hundred endpoints).

## [0.4.1] - 2026-11-03

### Security

- **Distrusted CA keys are reported, on any Go version**
  (CRYPTO-REVIEW-004 (internal)). A new bundled distrust list is
  matched by key (SPKI SHA-256) and by certificate fingerprint. Its first entry is the eight eMudhra intermediate CAs
  of October 2026, whose P-384 private keys are below 256, with their Sectigo cross-signs. The new rule
  `CERT.DISTRUSTED-KEY` (critical) fires on served chains and on certificates found on hosts, in files and in
  imports.
- **A chain through a distrusted key is still evaluated.** 0.4.0 rejected these chains only because Go 1.27.3
  drops them inside `crypto/x509`, and the report showed just "x509: no valid chains built". The evaluation now
  builds signature-valid paths itself. Each store's result keeps the path, names the listed certificate and its
  position, and says why the store does not trust it. Every other rule still runs. Evaluation version `eval/13`.

### Added

- **CRL revocation checks, opt-in** (`--revocation` on `tls scan` and `serve`; CRYPTO-REVIEW-004 P1b). Every
  certificate on the served path is checked against the CRL it names, signed by its own issuer, up to the root.
  New rules: `REV.REVOKED` (critical), `REV.CRL-BAD-SIGNATURE` (high), `REV.CRL-STALE` (medium) and
  `REV.UNKNOWN` (low). They read *not checked* when lookups are off.
  - **Status, not gate:** a revoked certificate stays on the path, and trust and every other rule are unchanged.
  - **Hostile URLs are guarded:** fetches are plain HTTP only, with a 16 MiB size cap and timeouts, and every
    connection's real address is checked. Private, loopback and cloud-metadata addresses are refused unless
    `--revocation-private` is set.
  - **Caching:** CRLs are cached until their nextUpdate.
  - **Not OCSP:** OCSP responders are still never contacted.
  - **Tested:** fixtures are produced by OpenSSL (`testing/pki/make-crl.sh`), including IDP scope, partitions,
    delta and wrong-key CRLs, and a fuzz target runs in CI.
  - Settings and Help show whether lookups are on.
- **Safer upgrades** (PRD-016 (internal) Phase 0). The server still upgrades
  its database at launch, from any earlier version, after a backup; now it also:
  - refuses to run two servers on one database, and refuses to upgrade a database another CipherHorizon process
    is using (a `<database>.lock` file next to it; the OS releases the lock if the process dies);
  - checks there is room for the backup first, and changes nothing if there is not;
  - checks the database after upgrading it, and if a step or the check fails, puts the file back exactly as it
    was, keeps the failed copy for diagnosis, and refuses to start;
  - records each upgrade (from which schema to which, by which version, and the backup) in the database.
- `cipherhorizon db status` (schema, what an upgrade would do, backups, upgrade history, whether a server is
  using it), `db check` (SQLite integrity check, references, structure; exit 2 on a problem), `db migrate`
  (`--dry-run` to rehearse) and `db restore BACKUP-FILE` (the server must be stopped; the replaced database
  is kept beside it).
- `serve --migrate refuse`: for change-controlled sites, stop instead of upgrading an older database, so the
  upgrade is run as its own step with `db migrate`.

### Changed

- Root stores refreshed from CCADB (2026-11-03). Mozilla has removed emSign ECC Root CA - G3, emSign ECC Root CA -
  C3 and emSign Root CA - C1, and Chrome Root Store v43 has removed emSign ECC Root CA - G3. Chains through these
  roots now read "no path to a root" in those stores; `CERT.DISTRUSTED-KEY` still names the reason. CT log list
  refreshed: Google's logs are now named like "Google Argon2026h2".
- Dependencies: modernc.org/sqlite 1.61.0; the Go build image and the GitHub Actions used by CI and releases
  updated to their latest pinned digests.

### Upgrade notes

- Schema 15 → 16: adds the `upgrade_log` table. Nothing existing is changed; the upgrade takes under a second.
- From this version on, a second `serve` on the same database exits with a message naming the process using
  it. If you ran two servers on one file before, give each its own `--db`.
- A database upgraded by this version is refused by 0.4.0 and earlier ("newer than this program
  understands"). To go back, restore the backup made before the upgrade with `cipherhorizon db restore`
  (this version) and then run the older one.

## [0.4.0] - 2026-10-22

### Security

- Built with Go 1.27.3 (GO-2026-6809). `crypto/x509` now distrusts compromised intermediate certificates, and the
  trust check uses it.

### Added

- **Classical strength for every detected algorithm** (PRD-010 (internal),
  ENH-001 (internal)). Strengths are computed with NIST's own methods, and the tests
  reproduce NIST's published tables:
  - RSA and finite-field DH by the General Number Field Sieve estimate (FIPS 140-3 IG D.B, SP 800-56B Rev. 2
    Appendix D);
  - elliptic curves at half the order (SP 800-186);
  - ciphers and hashes by SP 800-57 Part 1 Tables 2 and 3;
  - post-quantum algorithms by their NIST category.

  Where it shows:
  - **TLS report and PDF:** each cipher suite's word now comes from the server and is as strong as its weakest
    part (cipher, key exchange, certificate key, MAC), with its bits and that part named. Groups and certificate
    keys show their bits.
  - **API:** the evaluation (`eval/9`) carries `suiteStrength` and `keyStrength`; stored scans are re-evaluated
    on start.
  - **CLI:** `tls scan --details` prints each suite's and group's strength.
  - **Inventory:** a *Classical strength* column, and `classicalStrength` on every algorithm and key row of
    `/api/v1/inventory`.
  - **SSH reports** (page and PDF): a strength for every key exchange, host key (by the presented key's size),
    cipher and MAC.
  - **CBOM:** `classicalSecurityLevel` on every algorithm with a strength (1.6 and 1.7).
- **Every algorithm by class: asymmetric, symmetric, hash** (PRD-011 (internal), #20).
  - A TLS report's Configuration ends with *Every algorithm, by class*: one lane per class, each algorithm with its
    role, a bits bar, its post-quantum status and the suites or certificates that use it, the weakest ringed.
  - Every suite row shows its parts (cipher, key exchange, signature, MAC, key-derivation hash) as cells with their
    bits, the weakest ringed.
  - The Inventory filters algorithms by class (`?class=`, a segmented control), and its *Kind* says the class.
  - The report's CBOM tab has a *Classical strength* column.
  - The PDF and `tls scan --details` list the algorithms by class, and the CLI lists each suite's parts.
  - API: the evaluation (`eval/10`) carries `algorithms`, and every suite part carries its `class`.
- **Open any certificate and read the whole X.509 document** (PRD-012 (internal), #21).
  - Every certificate in the chain and the CBOM tab opens its page.
  - The page shows the chain it was served in, its validity, the key and the issuer's signature with their strengths
    and post-quantum status, its names and uses, every extension with its criticality and decoded value, the
    identifiers to copy, and the PEM (folded) to copy or download.
  - It is decoded from the DER the scan kept (`GET /api/v1/certificates/{sha256}/x509`), so earlier scans have it
    too.

- **Instruments, not paragraphs: the report, the certificate page and the Inventory are rebuilt**
  (PRD-013 (internal), UX-DESIGN-011 (internal)).
  One set of shared instruments draws every quantity the same way on every page: a 0 to 256 bits bar over the
  strength bands, a strength chip, a part cell, a post-quantum glyph, a status tile, a validity bar, the hygiene
  gauge and the readiness stepper. Each says in words what it shows.
  - **Summary:** four figures (readiness, hygiene, the weakest classical strength, the certificate), *Fix first* as
    the three things to fix first, each with one chip saying when, the rest folded under a line that counts them, one bar of every check's result, and a tile per area that opens it.
  - **Configuration** is one place to check the whole setup, in a reviewer's order: protocols and cipher suites
    (what a current client gets, then each version with its groups and its suites in the server's order), the
    certificate chain (each card opens its certificate; a missing issuer is drawn), key exchange and signatures,
    revocation, protocol features, and every algorithm by class. Every TLS version starts folded to one line that
    says whether it should be on and how its suites rate. A row of chips at the top jumps to each part, and
    each part ends with the issues found in it. HSTS shows the header as sent.
  - **Inventory:** algorithms *By class* and *By classical strength* (`?strength=`: broken, below-112, 112, 128,
    192, 256, not-rated), each bar opening its list; the list is weakest first, with a bits bar.
  - **SSH reports** (PRD-014 (internal),
    UX-DESIGN-012 (internal)) get the same one-stop Configuration: version and
    software (what a current client gets, as a banner), key exchange (readiness, then each method as a row with its
    bits bar, post-quantum glyph and baseline mark), host keys (a card per key), ciphers, MACs and compression, and
    the baseline (a tile per requirement linking to its source, the changes as chips in their parts, the
    `sshd_config` lines). The Summary has the same four-figure strip, and the baseline is line 1 of *Fix first*.
    Checked by CRYPTO-REVIEW-002 (internal).
  - **Scanner:** a TLS scan records whether the server negotiates the heartbeat extension (RFC 6520).
  - Every number and claim on these screens was checked against its source
    (CRYPTO-REVIEW-001 (internal)).

### Changed

- **Breaking (API):** the evaluation is now `eval/12`, and stored scans are re-evaluated on start. The `band` field
  uses the new hygiene band names (below), and a section's `status` can be `unknown` (revocation, when nothing
  vouches for the certificate). Integrations that match on band names or on the set of statuses must be updated.
- **The TLS hygiene bands have new names:** Excellent, Good, Fair, Poor, Failing (they were Strong, Sound, Fair,
  Weak, Broken). *Strong* and *Weak* now mean only a suite's strength (UX-REVIEW-010, #22). The scores and the
  thresholds are unchanged. Stored scans are migrated, and the API's `band` field uses the new names.
- **Each suite gains the hash that derives its keys as a part**, rated in that use (SP 800-57 Table 3). With NIST's
  numbers it changes no word.
- **Signature algorithms are rated as their hash and their key together**, so `SHA256withRSA` from an imported CBOM
  now reads 128 bits instead of *not rated*.
- **The report's Summary:**
  - the line under *N things to fix* names the first one;
  - the *Cipher suites* row names the weakest suite and its bits;
  - the Overview's TLS endpoints tile keeps to its count and the exposed figure.
- **The Inventory explains every *not rated* strength** on the row.

- **Suite strength words follow the weakest-part rule**, so some suites read differently:
  - a suite authenticated by an RSA-2048 certificate (112 bits) is now *Acceptable*, not *Strong*;
  - a suite with a 1024-bit DH prime is *Weak*.

  The words are defined in docs/methodology.md and explained in Help.

### Fixed

- **Reports on real servers say the right thing** (PRD-015 (internal),
  CRYPTO-REVIEW-003 (internal); eval/12, stored scans are re-evaluated on start):
  - a server whose only suites Go's TLS client will not offer (3DES, RC4, NULL, small DH) had its no-SNI fallback
    certificate reported as its own; the served chain is now read from the scanner's raw TLS 1.2 handshakes, which
    also finds an RSA certificate a server keeps for RSA-only clients. Scan such servers again;
  - a leaf signed straight by an unknown root is no longer called a missing intermediate;
  - a chain under Superfish, eDellRoot or DSDTestProvider is *The certificate chains to a root whose private key is
    public* (critical);
  - revocation reads *Status unknown*, not *Good*, unless a stapled OCSP response vouches for the certificate;
  - an untrusted root is described as a private CA or a public root since removed, not only as a private one;
  - a composite DH modulus is critical, and a DH prime that is not a safe prime is low;
  - at equal bits, the weakest classical strength picks a disallowed algorithm (3DES) over an allowed one.
- **SSH evaluation (eval/11; stored scans are re-evaluated on start):**
  - a truncated MAC is as strong as its tag: hmac-sha1-96 is 96 bits, not 128 (NIST SP 800-107 Rev. 1);
  - the next steps name OpenSSH releases only to a server that identifies as OpenSSH;
  - a baseline rule with nothing to judge (the RSA size rule on a server with no RSA key) says it does not apply
    instead of *Met*.
- **Single-DES suites (56-bit key) are Insecure, not Weak** (#18).
- **The TLS hygiene figure on a report's Summary opened *About this report*.** It now opens how the score was worked
  out, on Weaknesses.
- **A running scan's connection count could go backwards.** Concurrent probes reported counts out of order, and
  progress writes could land out of order. The count now only moves forward, and writes are serialised. This was
  found by a CI run of the workflow test.

## [0.3.0] - 2026-10-17

### Changed

- **The remote TLS CBOM says how it knows each fact, and keeps every identifier it read**
  (AUDIT-TLS-CBOM-001 (internal)). All of it is additive: new components,
  `cipherhorizon:*` properties, and CycloneDX 1.7 fields the schema defines. See docs/cbom-model.md.
  - **Evidence states.** Every component has `cipherhorizon:evidence`:
    - `observed`: a ServerHello, or a certificate and what it states;
    - `accepted`: a group or signature scheme a single-item probe was answered for;
    - `derived`: what an accepted suite's IANA entry names;
    - `negotiated`: used by the one handshake a current client completed.

    A negotiated component also says which version (`negotiated-in`).
  - **Coverage.** The document's metadata states, per scan stage, whether it was done, not tested, not applicable,
    not reached, cut by the budget or inconclusive, and whether the scan was complete. An absent component can now
    be told apart from an untested one.
  - **No identifier is dropped.**
    - A certificate signature or key algorithm the catalogue does not know is kept by the OID read from the
      certificate (`identifier-status = unrecognised`), with no family guessed.
    - Every accepted group is listed with its IANA code point, including brainpool, binary and GOST curves.
    - The TLS 1.3 signature schemes are also listed with their code points.
  - **RSASSA-PSS parameters** are decoded per certificate: hash, mask generation, salt length and trailer field, with
    RFC 8017 defaults marked.
  - **Suites reference their MAC or hash:** HMAC-SHA-1, HMAC-SHA-256, the new HMAC-SHA-384 (1.2.840.113549.2.10),
    HMAC-MD5, or the SHA-256/SHA-384 of an AEAD suite's PRF or HKDF.
  - **Certificates carry every extension.**
    - The 1.7 common names: subjectAlternativeName, authorityInformationAccess, crlDistributionPoints,
      authorityKeyIdentifier, subjectKeyIdentifier, signedCertificateTimestamp.
    - Every other extension as a 1.7 custom extension named by its OID: name constraints and the TLS Feature
      decoded, unknown ones marked `not decoded`, critical flagged.
  - **The served chain is linked:** `issued-by`, only to a certificate the server sent. Each certificate says which
    handshakes returned it (`seen-in`, `no-sni`).
  - **Public keys** carry their SPKI SHA-256 (the 1.7 `fingerprint`) and RSA exponent.
- `tls-report/2` gains optional certificate fields: `signatureParams`, `authorityKeyId`, `subjectKeyId` and
  `extensions`. Older reports read as before.

## [0.2.0] - 2026-10-17

### Added

- **Charts you can act on.** Every chart mark that counts something opens it, already filtered
  (PRD-009 (internal), UX-DESIGN-008 (internal)):
  - **Overview:**
    - a readiness level opens the TLS endpoints or SSH servers at that level (both, as two links, when both
      protocols are there);
    - a severity chip opens the findings of that severity;
    - "N exposed to harvest-now-decrypt-later" opens that protocol's exposed endpoints.
  - **Inventory:**
    - each ring segment and legend row opens the algorithms with that post-quantum status;
    - each *By purpose* segment opens that purpose and status;
    - a *Replace first*, protocol or software row opens exactly that item;
    - each certificate-expiry segment opens the certificates in that window.
  - **A report's history:** each point opens the scan it stands for.
  - **The same behaviour for every mark:** a tooltip on hover and keyboard focus, the other marks dimmed, Tab and
    Enter, a name that says what opens.
- **Filters in the address.** The TLS and SSH lists (`level`, `exposed`), Findings (`severity`, `status`, `kind`),
  Certificates (`expires`, `key`, `sig`, `origin`) and the inventory lists (`q`, `name`, `quantum`, `purpose`,
  `source`) read their filters from the URL and write changes back. A filtered list can be bookmarked, and Back
  returns to the chart. A filter the page has no control for shows as a removable chip.
  - `GET /api/v1/inventory` gains `quantum` (vulnerable, safe, unknown), `purpose` and `name` (exact). `vulnerable=1`
    still works.
- **Quiet motion.** Everything is listed in DESIGN.md §9, and all of it is off under reduced motion:
  - rings sweep to their share;
  - inventory bars grow;
  - history points arrive after their line;
  - figures count to their value once;
  - a list cross-fades when its filter changes;
  - clickable cells show an accent edge;
  - a pressed button settles 1px.
- **`serve --port`, and `CIPHERHORIZON_PORT` / `CIPHERHORIZON_ADDR`.**
  - The port can be changed without retyping the host, and `--addr` may be a host alone (`--addr 0.0.0.0 --port 9000`).
    `--port 0` takes any free port and prints it.
  - A port already in use now says so and suggests the next one, instead of a raw socket error.
  - `healthcheck` follows the same variables, so the container image, compose file and Quadlet unit change port
    with one variable. See [Choosing the port](docs/engineering/INSTALL.md#choosing-the-port).

### Changed

- **The CBOM lists what it used to leave out** (CBOM-REVIEW-002 (internal)).
  Consumers keyed on component counts will see more components:
  - **Legacy bulk ciphers:** a suite's 3DES, RC4 (export RC4-40 included), DES and RC2 cipher is now an algorithm
    asset, with its cited classical status. Before, a server accepting only such suites had none of them in its CBOM.
  - **Named-curve key exchange:** accepted groups `secp256r1`, `secp384r1`, `secp521r1` and `x448` are now
    `ECDH-P256`, `ECDH-P384`, `ECDH-P521` (id-ecDH with the curve) and `X448` (1.3.101.111), judged
    quantum-vulnerable. Before, they were missing.
  - **Certificate signatures:** a certificate's signature algorithm is now exact, with its OID. For example
    `ecdsa-with-SHA256` (1.2.840.10045.4.3.2), `sha256WithRSAEncryption` (1.2.840.113549.1.1.11) or `RSASSA-PSS`
    (1.2.840.113549.1.1.10), instead of the family `ECDSA` (no OID) or `RSA` (the key's OID).
  - **ChaCha20-Poly1305** carries its OID, 1.2.840.113549.1.9.16.3.18 (RFC 8103).
  - **CycloneDX 1.7 certificates** fill `serialNumber` and `fingerprint` (SHA-256). 1.6 keeps the
    `cipherhorizon:cert-serial` property.
  - A static-RSA suite lists RSA once, not twice.
- The container image sets `CIPHERHORIZON_PORT=8080` and runs `serve --addr 0.0.0.0`. Its health check no longer
  names a port. The systemd unit passes `--addr 127.0.0.1`, so `CIPHERHORIZON_OPTS="--port 9000"` works.

### Fixed

- **Two keys with one name were one inventory row with a random status.** Keys are named by their certificate's
  subject, so an ECDSA and an ML-DSA certificate for the same host merged into one row. That row was
  quantum-vulnerable or quantum-safe depending on the order the merge read them, so the Inventory's counts could
  change between two loads of the same data.
  - A key's algorithm is now part of its identity: such keys are two rows, each with its own status, and the list
    names the algorithm.
  - Any disagreement between sources resolves to the worse status, whatever the order.

## [0.1.1] - 2026-10-14

### Fixed

- **Release notes.** A GitHub release now carries its CHANGELOG section. The release configuration disabled
  GoReleaser's changelog, which also dropped the notes file, so v0.1.0 was published with only the verification
  footer (its notes were then set by hand).
- **The container smoke test passes against a published image on Podman.** It declares the health check in exec
  form (the image has no shell), says to pass `CERT=` and `KEY=` when `openssl` is missing, and no longer stops
  at random under `pipefail`.

### Changed

- **Fewer entries per image in the container registry** (5 instead of 9): no BuildKit SBOM and provenance
  attestations, and GitHub's provenance attestation is no longer copied into GHCR. Provenance is still verified
  with `gh attestation verify`; SBOMs are release assets, as before.
- **The release verifies the image signature before it publishes** anything, with the command users are given.
- No website for now: the GitHub Pages workflow is removed; `site/` is kept.
- Dependencies: `modernc.org/sqlite` 1.60.1; GitHub Actions `setup-node` 7.1.0, `upload-artifact` 7.0.2,
  CodeQL 4.38.3, `sbom-action` 0.24.3.

## [0.1.0] - 2026-10-13

### Fixed

- **Post-quantum certificates are seen.** The scanner's own TLS 1.3 hellos offered no ML-DSA signature scheme, so a
  server whose only certificate is ML-DSA, and which picks its certificate before answering (as OpenSSL does),
  refused them: TLS 1.3 looked unsupported and the endpoint was rated L0. Every TLS 1.3 hello now offers
  ML-DSA-44/65/87.

### Added

- **SSH servers.** CipherHorizon now audits SSH servers as well as TLS endpoints, with its own SSH implementation
  (standard library only). It reads what a server offers, negotiates as OpenSSH 10.6 would (the ML-KEM hybrid
  included), fetches and verifies every host key (Ed25519, ECDSA, RSA, ML-DSA, the composite
  `ssh-mldsa44-ed25519`), and never logs in. At most 24 connections a scan; the address guard applies.
  - **A page of its own**, *SSH servers*, beside *TLS endpoints* in the menu, each with its own columns.
  - **Readiness L0 to L4** by SSH's own rules: hybrid key exchange for L3, a post-quantum host key for L4.
  - **Judged against the CipherHorizon SSH baseline 2026**, a cited list of what an SSH server may and must offer.
    The report says whether the server meets it and gives the `sshd_config` lines that would make it. Checked
    against real OpenSSH 9.2 and 10.0: `sshd -t` accepts the lines, and the rescan meets the baseline.
  - **18 cited checks**, an SSH CBOM, an SSH PDF, history with diffs, and `cipherhorizon ssh scan` with
    `--baseline` and `--fail-on baseline`. `cipherhorizon ssh baselines` lists the baseline with its sources;
    `GET /api/v1/ssh/baselines` returns it.
  - **`demo-targets`** serves seven SSH servers (base+20 to base+27), from an SSH-1 banner to an ML-DSA host key,
    one of them hardened to meet the baseline.
- **Signature schemes (TLS 1.3).** A new scan stage tests, one scheme per hello, which signature schemes the
  server holds keys for, with a control that catches servers answering regardless. An accepted ML-DSA scheme lifts
  L3 to L4 even when the default certificate is classical. Shown in the report, the PDF and the endpoint CBOM.
- `demo-targets` serves an ML-DSA-only and an ECDSA + ML-DSA TLS server (both L4).
- **Linux packages.** `.deb` and `.rpm` (amd64, arm64) install the binary, the hardened systemd unit and
  `/etc/cipherhorizon/env` for its options (kept on upgrade). The service is installed but not started.
  Upgrades restart a running service; removal stops it and keeps the database. CI installs both packages on
  every change.
- **Windows service.** `cipherhorizon service install|status|start|stop|uninstall`. Install copies the program
  to Program Files and keeps its data and log in `C:\ProgramData\CipherHorizon` (readable by SYSTEM,
  Administrators and the service only). The service starts at boot, runs as `LocalService` and restarts after
  a failure.
- **Podman Quadlet unit and macOS launchd agent** in `deploy/`, and
  [docs/engineering/INSTALL.md](docs/engineering/INSTALL.md): each OS, where the data lives, backup, restore,
  upgrade and removal.

### Changed

- **The product is multi-protocol.** It introduces itself as post-quantum readiness for the protocols your
  organisation runs on: TLS, SSH and, next, VPN. This applies to the CLI, the container label, the packages, the
  README, the site, the sign-in panel, About, Help, the sidebar and the PDFs.
  - **The Overview** has a card per protocol, each with its own measure, and the readiness scale states its rules
    for TLS and for SSH.
  - **The scan box** says *Scan as TLS* or *Scan as SSH* before it scans.
  - **Findings** filters by protocol.
  - **Reports** groups documents by protocol.
  - **No list, total or sort ever adds an SSH result to a TLS hygiene score.**
- **The endpoints CSV** gains `ssh_baseline`, `ssh_baseline_meets` and `ssh_baseline_changes` columns.
  `GET /api/v1/scans` takes `kind=`.
- Evaluations are `eval/8`; each endpoint's latest result is re-evaluated on start. Migration 14 stores each SSH scan's baseline
  verdict.
- Go 1.27 or newer is required to build (`crypto/mldsa`).
- **The database has a home.** Without `--db`, the database now goes in the per-user data folder
  (`%LOCALAPPDATA%\CipherHorizon`, `~/Library/Application Support/CipherHorizon`,
  `~/.local/share/cipherhorizon`) instead of whatever folder the server was started from. `CIPHERHORIZON_DB`
  overrides it. A `cipherhorizon.db` already in the current folder is still used, with a notice, so no history
  goes missing.
- `docker-compose.yml` and the Quadlet unit declare the health check themselves (exec form, no shell). An image
  built by Podman (OCI format) drops the Dockerfile `HEALTHCHECK`, so the container showed no health status.


### Changed (breaking, for scripts that read the CLI)

- `tls scan` now prints the verdict first: readiness level, TLS hygiene score, checks run, then what to do, worst
  first. `--details` adds the raw protocol, suite, group and certificate tables that used to be the whole output.
- `tls scan --json` emits one `{target, report, evaluation}` object per target instead of an array of bare reports.

### Changed (owner review, UX-REVIEW-008 (internal))

- **Sign-in is off by default:**
  - **Turning it on:** in the new **Settings** page, which creates the first administrator in the same step.
  - **Server flags:** `serve --sign-in auto|on|off` (`--login` and `--no-login` remain as aliases).
  - **Existing accounts:** a database that already has accounts keeps sign-in on.
  - **On the network:** a server listening beyond loopback refuses to start open unless given `--open-network`. The container image passes it and is published on host loopback only; the Caddy compose file forces sign-in on.
  - **Turning it off** asks for the administrator's password and says what will happen: every session ends, accounts are kept but frozen until sign-in is on again, history keeps its names, and actions while it is off are recorded as *Anyone (sign-in off)* with the address they came from. Turning it on again restores everyone's roles.
- **The product icon** is a plain flat padlock on a blue tile, with the tagline *TLS and post-quantum scanner*.
- **About, Help and Settings are separate pages:**
  - **About:** the product, its version, standards, credits, licences and reference data.
  - **Help:** how to use it and how it judges, with a contents list.
  - **Settings:** sign-in and the server's configuration.
- **Overview:** the readiness scale counts your endpoints at each level.
- **The navigation rail holds places only:**
  - **Scan a URL** moved from the rail to the Overview's scan box and the Endpoints page.
  - **The foot is compact:** Settings, Help, About, the account, then one line for the credit and the version.
  - **No scroll pane:** the rail fits a laptop screen without a scroll pane of its own.
- **Endpoints:** one way into a row, one findings badge per row, and the STARTTLS protocol under the address.
- **The endpoint summary** leads with post-quantum readiness on its L0 to L4 scale. The certificate's colour follows its
  expiry, with trust said in words.
- **The machine page** lists quantum-vulnerable algorithms first.
- **Fixed:** a badge overflowing in Findings; Inventory counts spilling out of their card, and two figures that
  disagreed because one counted keys.
- **Reports:** the OMB M-23-02 export uses one system picker.

### Added (launch 1.0, PRD-007 (internal); results in QA-REPORT-007 (internal))

- **Windows version information and icon.** `cipherhorizon.exe` and `cipherhorizon-collector.exe` now show their version (file version `MAJOR.MINOR.PATCH.0`, product version in full), product name, publisher, description and the padlock icon under Properties > Details, instead of a blank version (0.0.0.0). Release builds take them from the tag (`scripts/winres.sh`, run by GoReleaser).
- **STARTTLS** for SMTP (and submission), IMAP, POP3, FTP, XMPP, LDAP and PostgreSQL.
  - **Choosing it:** automatic by well-known port, by scheme (`smtp://host`), with `tls scan --starttls`, or per endpoint in the UI.
  - **Reports** say "via STARTTLS (SMTP)", and the HTTP area is reported as not applicable.
  - **Refusals:** a service that refuses STARTTLS fails at once, naming the protocol and its reply.
  - **Demo targets** add one STARTTLS service per protocol.
- **CI gate:** `tls scan --fail-on 'level<L3,score<70,severity>=high,finding=ID'` exits 3 when a target meets a
  condition or cannot be scanned. A GitHub Actions example is in [docs/CI.md](docs/CI.md).
- **Scan scope:** `serve --scan-allow` (networks, addresses, domains), checked when an endpoint is added and on the
  real address of every connection. About and the start-up log state the scope.
- **Audit trail:**
  - Every state-changing API call is recorded.
  - Administrators get an **Activity** tab on Users (sign-ins and changes, filters, CSV export) and `GET /api/v1/audit(.csv)`.
  - Scans record who started them.
- **Session hardening:**
  - A password change rotates the session.
  - Over HTTPS the cookie is `__Host-ch_session`.
  - The first-run setup code expires after 24 hours.
- **HTTPS that passes its own scan:** TLS 1.2 limited to ECDHE with AEAD, TLS 1.3 with X25519MLKEM768, and HSTS on
  HTTPS responses. Expected TLS handshake errors are kept out of the log.
- **Inventory scripts** (engine 2.0.1):
  - **Linux engine:** facts file is owner-only (`umask 077`); refuses to run without `mktemp`; no shell expansion of signature patterns.
  - **Windows engine:** facts file readable by its owner, Administrators and SYSTEM only.
  - **Windows run command:** `Unblock-File` with `RemoteSigned` first; Bypass only as a fallback.
  - **Checking a script:** `cipherhorizon scripts list|export DIR` prints and writes the scripts and their SHA-256s
    from the binary; releases attach them under the signed checksums.
- **Operations:**
  - `cipherhorizon db backup FILE` makes an online, owner-only copy.
  - Only the newest three pre-migration backups are kept.
  - A hardened `docker-compose.yml`, `deploy/compose-caddy.yml` (automatic HTTPS) and a sandboxed `deploy/cipherhorizon.service`.
  - [docs/deploy.md](docs/deploy.md) and a [release checklist](docs/engineering/RELEASE-CHECKLIST-1.0.md).
- **The Offset theme** ([DESIGN.md](DESIGN.md) v2):
  - **Look:** Offset's paper, navy and blue; 4px shape; Geist, Geist Mono and Newsreader bundled under the SIL OFL.
  - **Logos:** a flat logo (three bars at Offset's -27.6 degree angle, a keyhole) in colour, on-navy and one colour, also on the PDF cover with the standards it rests on.
  - **The story:** told on the sign-in screen, the Overview and About.
- **Launch materials:**
  - the README, rewritten;
  - a static documentation site (`site/`, GitHub Pages workflow);
  - screenshots made from demo data (`testing/e2e/screenshots.mjs`);
  - launch post drafts.
- **Tests:**
  - fuzzing for uploaded facts files and systems CSV;
  - container and three-distribution deployment scripts (`testing/deploy`);
  - design, contrast, copy and link checks;
  - all wired into CI.

### Security

- `golang.org/x/text` v0.41.0 (GO-2026-6629).
- [SECURITY.md](SECURITY.md) describes the new cookie, setup-code expiry, the bounded password hashing, the sign-in log
  retention, backups and script verification.

### Added (earlier in this cycle)

- **Sign-in and accounts** ([ADR-0018](docs/decisions/ADR-0018-accounts-and-sign-in.md)).
  - **Accounts** with administrator, analyst and viewer roles, enforced on every API route.
  - **Passwords** are salted PBKDF2-SHA256 hashes (600,000 iterations, Go standard library).
  - **Sessions** are server-side, in an HttpOnly, SameSite=Strict cookie (Secure over HTTPS) that is stored only
    as its hash. They end after 30 minutes idle or 12 hours, at sign-out, and on a password change (other
    sessions).
  - **Against guessing:** lockout after five wrong passwords, a per-address rate limit, and one generic error.
  - **First run:** the administrator is created with a one-time setup code printed in the server log.
  - **Administrator-made accounts** get a temporary password that must be replaced first.
  - **Pages and log:** Account (password, active sessions) and Users (accounts, sign-in log), plus a sign-in log
    that never holds a password.
  - **Console recovery:** `cipherhorizon user list|add|reset-password|unlock`.
  - **HTTPS:** served directly with `--tls-cert/--tls-key` (TLS 1.2+); plain HTTP is refused beyond loopback
    unless `--plain-http` (TLS proxy in front).
  - **Defaults:** sign-in is on; `--no-login` keeps the single-user loopback mode. `--token` remains an
    automation token for scripts and CI.
- **Visual redesign** to a written design system, [DESIGN.md](DESIGN.md) (audit:
  UX-AUDIT-006 (internal)).
  - One flat accent taken from the logo, cool graphite neutrals, and hairlines instead of shadows.
  - One radius system (6/8/12, 4 for badges).
  - Sentence-case labels; mono for machine values.
  - A left-aligned Overview hero with the post-quantum readiness scale as its legend.
  - Status bands instead of grids of identical cards.
  - Report action items grouped so each reason is said once.
  - Calmer motion (one page fade, colour-only hover, loops only while a scan runs).
  - No em-dashes in the interface. Light and dark tuned for WCAG AA.

- **Reports show everything that was evaluated** (PRD-006). An endpoint report has five tabs: **Summary** (the
  verdict, "N checks run: F found a problem, P found none", and action items in plain words: why it matters, how
  urgent, what to do), **Configuration** (a matrix of every TLS version, SSLv2 to TLS 1.3, with the suites each one
  ran by strength, forward secrecy and key-exchange groups; open a version to see its suites; then the certificate,
  key exchange, features and HTTP), **Weaknesses** (every check run, found or not, with evidence, sources and triage;
  the published attacks; how the score was worked out), **CBOM** (the endpoint's CycloneDX CBOM as a table, with
  1.7/1.6 downloads) and **History**. The evaluation records every check it considered (`checks`, rules `eval/5`);
  the PDF adds the version table and the full check list.
- **Machine inventory is signature-driven.** The PowerShell and shell scripts are now small engines with a fixed set
  of read-only capabilities (registry values, certificate stores, files by name, installed programs, matching config
  lines, packages, certificate files; none runs a command). What they collect is a **signature database**
  (`internal/signatures/signatures.json`): 16 signatures, among them Windows Schannel protocols, ciphers and suite
  order, .NET TLS settings, crypto libraries shipped with applications, OpenSSH server algorithms and host key types,
  OpenSSL defaults and the system crypto policy. The server embeds the current signatures in each script it hands
  out, publishes the database (`GET /api/v1/collector/signatures`) and lists every item (what, from where, how, why)
  next to the downloads. Facts carry their signature; library files go through the collector's knowledge base (an
  application's OpenSSL 3.5 shows as able to do ML-KEM), configuration becomes CBOM components, and a signature
  without its own interpreter is still recorded. The machine page shows the configuration found and the software and
  libraries with versions and paths.

- **Inventory a machine with a script, not a program.** Two short, readable scripts replace the collector download:
  `cipherhorizon-inventory.ps1` (Windows PowerShell 5.1+) and `cipherhorizon-inventory.sh` (POSIX shell: Debian,
  Ubuntu, RHEL, Fedora, SUSE, Alpine). The UI shows each one's text and SHA-256 before you download it
  (`GET /api/v1/collector/scripts`, `/api/v1/collector/scripts/{name}`). They are read-only, install nothing, make no
  network connection and never read a private key; they write a plain-text facts file (host, OS, crypto-relevant
  packages, public certificates; certificate files contribute their CERTIFICATE blocks only). Uploading it
  (`POST /api/v1/hosts/ingest`, now also `text/plain`) runs the collector's own sensors and knowledge base on those
  facts, so the result is the same CBOM. The knowledge base now also recognises RPM and Alpine package names
  (`openssl-libs`, `gnutls`, `nss`, `krb5-libs`, …). The Go collector stays buildable from source; it is no longer
  offered as an unsigned download.

- **Real PDF reports.** *Download → PDF* on a report now saves a formatted A4 document made by the server
  (`GET /api/v1/scans/{id}/report.pdf?kind=full|tls|cert`) instead of opening the browser's print dialog: a cover with
  the endpoint and scan, summary figures, Fix first, a section-by-section table, every section with its facts and
  tables (chain as served, trust per store, suites, groups, features, attacks), every finding with its fix, evidence
  and linked sources, how the TLS hygiene score was worked out and how the scan was done; page numbers and a PDF
  outline. The certificate report adds every field of every certificate. **Inventory → Download → PDF** gives the
  inventory report (`GET /api/v1/inventory/report.pdf`). Written by a small PDF writer in the module (standard fonts,
  no new dependency).
- **The Inventory is a dashboard.** It opens on figures, not tables: post-quantum status (a ring), what to replace
  first (quantum-vulnerable algorithms and keys, most used first), algorithms by purpose, protocol versions,
  certificate expiry and the most recent sources (`GET /api/v1/inventory/dashboard`). Each list is a page of its own,
  one click deeper (`#/inventory/algorithms`, `/keys`, `/certificates`, `/protocols`, `/software`, `/sources`);
  certificate keys are named by their common name. The lists now include imported CBOMs, marked as such.

- **A focused product: scan, reports, inventory** (PRD-005, ENG-HANDOFF-004). The interface is reorganised around
  the two jobs the product does. The menu has four entries: **Scan** (the home page: type an address, press Enter, get
  the report), **Reports** (every endpoint with its latest report, a fleet summary, and the fleet's findings and scan
  activity as tabs), **Inventory** and **Systems**. Old addresses redirect to their new place.
  - **Inventory**: every algorithm, key, certificate, protocol and software component seen by your scans, your
    machines and (optionally) imported CBOMs, with its post-quantum status, where it was seen and when; filters by
    name, quantum-vulnerable and source; **Download CBOM** exports the whole inventory as one CycloneDX 1.7 (or 1.6)
    document, each component carrying `cipherhorizon:seen-in`. New read-only routes `GET /api/v1/inventory`,
    `/api/v1/inventory/summary` and `/api/v1/inventory/cbom` (behind the usual token and Origin checks).
  - **Add data**: one dialog for the three ways in (scan an endpoint, inventory a machine, import a CBOM); machine
    uploads and imports are listed under Inventory → Sources.
  - **Reports read in seconds**: the summary and *Fix first* on the first screen, then one line per section (name,
    status, one sentence); sections with a problem are open, the rest closed; evidence and citations behind *Why and
    sources*; *How we tested* in one *About this report* at the end. A report shows about 40 % of the words it did,
    and nothing is lost when everything is expanded. **Download** and **Copy link** sit at the top.
  - The fleet **Findings** list is one line per problem with how many endpoints and machines have it (3,302 words
    before, about 300 now).
  - **Systems** (formerly the Estate home page) keeps the ranked order and the match **Decisions** as a tab; "based
    on evidence only" reads "no owner details yet".
  - A test keeps internal words (estate, asset, service, host, ...) off the primary pages.

- **TLS scanner, phase T1: PKI depth and a self-explaining endpoint page** (PRD-004, ENG-HANDOFF-003). Scans now
  produce `tls-report/2` (a superset of `/1`): each part of the scan is a named **stage** that records whether it
  ran, why not, what it sent and how many connections it made; each served chain is kept **as served** (raw
  certificates in order), with the **stapled OCSP response**, the **SCTs** from the TLS extension, a **no-SNI**
  handshake for named targets, and the **parsed HSTS header**. Evaluation `eval/3` judges them:
  - **trust per root store**: bundled, dated **Mozilla** and **Chrome** root stores from the CCADB (CDLA-Permissive-2.0,
    attributed on the About page), with Mozilla's distrust-after dates and Chrome's `sct_not_after` applied; the
    machine's own store is no longer consulted unless `tls scan --os-trust` is given;
  - a **private CA bundle**: server-wide `serve --ca-bundle FILE`, and per system on the system page
    (`/api/v1/systems/{id}/trust-anchors`; certificates only, an upload containing a private-key block is refused
    unread, every change audited); adding or removing one re-evaluates that system's results at once;
  - **served-chain problems** (missing intermediate, order, extra certificates, an intermediate expiring first, size),
    **lifetime** against the CA/B Forum SC-081v3 schedule (public chains only), **EKU** checks, a weak RSA exponent;
  - the **OCSP staple** (revoked, for another certificate, bad signature, stale, unknown, Must-Staple missing; stapling
    not used only when the certificate names a responder) and **Certificate Transparency** (SCTs from all three
    sources, logs named from the bundled CT log list);
  - **DH groups** matched against the RFC 2409/3526/5114/7919 primes (a shared ≤ 1024-bit group is Logjam);
  - **HSTS** syntax, max-age 0, under a year, duplicates, no includeSubDomains;
  - the certificate served **without SNI** is shown in its own tab and noted (`CERT.NO-SNI-DIFFERENT`, info), but never
    scored as the endpoint's certificate: large sites deliberately serve a placeholder there;
  - **attack names as labels** on the finding that enables them (FREAK, Logjam, DROWN, POODLE, BEAST, SWEET32,
    CRIME, LUCKY13, RC4), never counted twice; a key served on an **SSLv2 endpoint anywhere in the estate** is
    reported on every endpoint that serves it; active-only attacks are listed as *not tested by design*.
  Every new rule is cited; see `docs/methodology.md`. Reference lists, their sources, dates and licences:
  `docs/reference-data.md` (`internal/refdata`, generated by `internal/refdata/gen`).
- **The endpoint page is one sectioned report**: a summary strip (readiness, TLS hygiene, certificate days left and
  stores trusting it, sections not checked), **Fix first** (the three most important findings, ordered by severity and
  then by whether they stop clients connecting), a sticky **section index** whose status is always a word and a symbol,
  and eight sections that each state their purpose, their status, the key facts in sentences, their own findings, all
  the data, and *How we tested*. Certificates & trust shows the chain as served, a validity bar with the lifetime limit,
  a trust row per store and the names checked, with one tab per chain (default, ECDSA, RSA, without SNI).
- **Re-evaluation** without a rescan: `POST /api/v1/scans/{id}/reevaluate` and a *Re-evaluate* button; results
  evaluated by an earlier version show their old layout with that button.
- `GET /api/v1/reference-data` and `GET /api/v1/trust-anchors`, and both on the About page.
- **CycloneDX 1.7 CBOMs** carry `certificateExtensions` (basicConstraints, keyUsage, extendedKeyUsage,
  certificatePolicies) for certificates from `tls-report/2` scans; 1.6 documents, which have no such field, omit them.
- `demo-targets` gains a private-CA target, a broken-chain target and a hostile-certificate target (ports 9448–9450).
- **A new mark**: a gradient shield (the "horizon", violet into amber) with a keyhole cut from it (the "cipher")
  in place of the flat nested-hexagon icon, in the sidebar and on the About page (`web/static/js/dom.js`'s
  `brandMark`). The README leads with an active-TLS-scanner-and-posture-score framing and a six-frame demo GIF
  (ranked Estate → cited reasons → PQC readiness and TLS hygiene on a scanned endpoint → the fleet-wide TLS
  overview → certificates → getting the collector), generated from the running app.
- **`cipherhorizon healthcheck [--addr HOST:PORT]`**: a hidden CLI subcommand that asks a running server's own
  `/api/v1/health`, without a token, and exits 0 or 1. It exists for the container image's `HEALTHCHECK`: the
  distroless base has no shell, curl or wget, so the binary checks itself.
- **`docker-compose.yml`** at the repository root: `docker compose up -d` builds the image locally and starts it
  with a persisted volume; a `.env` file (gitignored) supplies `CIPHERHORIZON_TOKEN`. See
  [docs/engineering/DISTRIBUTION.md](docs/engineering/DISTRIBUTION.md#install).
- **`.dockerignore`**: the build context no longer includes `.git`, local databases, prior builds or docs, which
  were previously sent to the Docker daemon on every build.
- **Estate model, WP-1** (PRD-003, ENG-HANDOFF-002; the first package of the 0.2.0 program). The database gains a
  **system** (the owned unit an owner answers for) above the assets, and an **estate graph**: certificates, algorithms,
  software, providers, protocols, suites and groups as entities, each with observations that say who saw them, how, how
  strongly and when. The graph is a *projection* of the stored scan reports and host uploads, which are never rewritten; it can
  be dropped and rebuilt (`cipherhorizon db rebuild-graph`, `db stats`). The same certificate seen by a scan, a host or
  two endpoints is one entity. Host and network evidence stay separate (ADR-0006); a host observation is never at the
  exercised rung, and a third-party document cannot establish bound, loaded or exercised.
- **System metadata**: owner, environment, criticality, exposure, data lifetime, and the M-23-02 manual items (FISMA
  id, FIPS 199 category, HVA id, hosting). All optional; empty means "not provided". `GET/PATCH /api/v1/systems`,
  CSV export/import (all-or-nothing, every problem named by line), and an append-only **audit log** of every change
  (`GET /api/v1/systems/{id}/audit`; the log cannot be edited or emptied, enforced by database triggers).
- Every asset now belongs to a system. Linking a TLS endpoint to a host merges their systems (refused, naming the fields,
  if both hold different operator-set values); unlinking splits them again.
- Every observation records its **source class** (scanner, collector, imported, operator). A host upload is attributed to the
  collector only when it names this product as its producer; anything else is imported.
- New API routes: `/api/v1/systems*`, `/api/v1/entities`, `/api/v1/graph/stats`. Tests now walk the real route table to
  check that every route needs the token and every mutating route refuses forged, cross-origin and wrongly typed requests.
- **Certificates, WP-2 and WP-3** (PRD-003 REQ-CERT; ADR-0015, ADR-0016; stage-3-certificates-report (internal)). Two new sensors describe the X.509
  certificates a host holds, **public metadata only, never a key**: `cert-files` (Linux trust stores and service
  directories) and `windows-certs` (the MY, Root, CA, TrustedPeople, TrustedPublisher and AuthRoot system stores, for the machine
  and the current user, through a new bounded, read-only, reviewed layer in `internal/winapi`). Each certificate carries its **key
  size and curve**, validity, signature algorithm, names, and whether a private key is associated at each place it was found. Key
  files are never opened and key blocks are never decoded; a test plants decoy keys and asserts no byte of them travels.
  A certificate a server presents and the same certificate a host holds are **one entity** with several places (shared
  `internal/certinfo`, one CBOM builder for both, in the standard's shape: the certificate points at a public-key component with its
  `size`).
- `GET /api/v1/certificates`, `/api/v1/certificates/{fingerprint}`, `/api/v1/systems/{id}/certificates`: end-entity certificates itemised with cited findings
  (expired, expiring, not yet valid, weak key, broken signature hash, and a quantum-vulnerable key in a certificate that outlives 2030 or 2035 per
  NIST IR 8547); roots and intermediates **summarised**, with any change to a host's set of roots reported. Key size is `null` with a note when no source
  recorded one; it is never guessed.
- Every sensor's counted limits (files not opened, certificates that could not be parsed, budgets hit) are now written into the CBOM as
  `cipherhorizon:coverage-limit` properties, so a reader sees how much was left out, not only that something was.
- Independent oracles: `compare-certs.ps1` (Windows, .NET `X509Store`; agrees on this machine, five negative controls caught) and `compare-certs.sh`
  (OpenSSL; agrees on a real Linux-style tree of Mozilla CA bundles; not yet run on a live Linux host).
- **Third-party CBOM import, WP-4** (PRD-003 REQ-ING; ADR-0017; `docs/importing.md`). `cipherhorizon import` and `POST /api/v1/imports` accept CycloneDX 1.6 and 1.7 CBOMs from CBOMkit, CBOM-Lens, cdxgen, Theia and others,
  validated against the specification's schema (embedded), after limits on size, depth, values and strings. **You name the system**; the document's own claim about its subject is only recorded. Imports are read as
  capability from source, or presence from a host or network scan, never as use, and **never as first-party**: an import can add to the estate graph but not overwrite what a scan or collector observed, and any
  disagreement is recorded and shown. Everything not modelled is counted by reason; keys and secrets found by other tools are counted and not stored. Provenance is recorded and audited; imports can be withdrawn.
  Checked on real CBOMkit, CBOM-Lens 1.6/1.7 and Theia documents (all validate; every component accounted for).
- **Correlation, WP-5** (PRD-003 REQ-COR). The product now proposes which TLS endpoint belongs to which machine, from exactly three deterministic rules: the endpoint's leaf certificate is held on a host (SHA-256), the endpoint's host name is the
  machine's name, the certificate names the machine. Each proposal is a reviewable **link** with the values that matched, a strength from a fixed table (never a score), and a state. Only a strong, unambiguous match made
  entirely of the product's own scanner and collector data joins on its own; everything else, and everything involving an imported document, is a proposal for a person (`GET /api/v1/links`, `POST /api/v1/links/{id}/confirm|reject`). A
  certificate on several hosts is shown as ambiguous and joins none; one on more than 25 systems is treated as shared infrastructure and joins nothing; chain and CA certificates never join; a rejected link is never proposed again; a confirmed join that
  loses its evidence is flagged for review, not undone; a join that would overwrite different values a person entered is refused with the fields named. The manual links of 0.1.0 are now confirmed links. Every decision is audited.
- **Prioritisation, WP-6** (PRD-003 REQ-PRI). `GET /api/v1/estate` ranks systems for post-quantum migration by four ordered, cited rules: recorded traffic exposed to
  harvest-now-decrypt-later against how long the data must stay secret, how exposed the system is, certificate and TLS defects, and how strong the evidence is. There is no composite
  score. Every row lists the rules and citations behind its place and says when it rests on evidence alone because nothing was entered; a system with no scan is not reported as safe, and a system known only from an
  imported document is ranked after what was observed and labelled a lead. The rules are published with the ranking and in `docs/methodology.md`.
- **CycloneDX 1.7, WP-7** (PRD-003 REQ-EXP-1, 2). CBOMs are written as **1.7 by default**; `--spec 1.6` (or `output.spec`) writes 1.6 for consumers that have not moved, and the scan CBOM route takes `?spec=`.
  Deprecated constructs are replaced, not doubled (`relatedCryptographicAssets`, `ellipticCurve`); `algorithmFamily` is set only where the registry has one, and the five catalogue entries without one are
  listed in `docs/exporting.md`. Both versions are validated against their vendored schemas. The importer reads 1.7's `relatedCryptographicAssets`, so a 1.7 document from another tool keeps its key sizes.
- **M-23-02 structure** (REQ-EXP-3): `GET /api/v1/systems/{id}/m2302.json` and `.csv` give the nine items for a system, each marked provided or not provided and by whom. It supports the structure; it does not claim compliance.
  Not yet covered: the supplier of software (item 5). The operating system (item 6) comes from the machine's own collector upload.
- **OpenAPI 3.1** (REQ-EXP-5): `GET /api/v1/openapi.json`, written by hand, with tests that fail when it and the route table disagree or a GET route answers a status it does not list.
- **The estate UI, WP-8** (PRD-003 REQ-UI; UX-DESIGN-002-estate-ui (internal)). The home page is now the **Estate**: systems in the order to
  look at them, each row expandable to its four cited rules and marked when it rests on evidence alone. New pages: a **system** (why it is
  ranked there, a details editor with an audit trail, services and machines with per-endpoint CBOM download, certificates with key sizes, matches with undo,
  imported sources, coverage, M-23-02 export, history), **Certificates** (filter by expiry, key, signature, origin; trust anchors summarised; changes to a machine's roots),
  **Review** (proposed joins with the matching rule and values; confirm or reject with a reason; a count in the menu) and **Imports** (choose a file, name the system,
  see the detected producer and what was not interpreted). The first run offers three doors: scan a service, inventory a machine, import a CBOM. `GET /api/v1/estate`
  rows now say how a system is known (`evidence`), and certificates say which kinds of source observe them (`origins`).
- **Menu, download and visual pass** (direct feedback on WP-8: the menu was hard to follow, there was no way to get the collector
  from the browser, About read as a wall of reference text, and the interface looked generic). The menu is now two labelled
  groups (Manage: Certificates, Review, Imports; Monitor: Endpoints, Hosts, Findings, TLS overview) under the single Estate
  home link, with About and a new **Get the collector** action moved to the sidebar footer, off the data menu. `GET
  /api/v1/collector/binaries` and `GET /api/v1/collector/binaries/{name}` let the running server hand out a collector binary
  placed beside its own executable (or in a `collectors/` folder there, one per platform) directly from the browser — the "How
  do I collect?" dialog and the About page both offer it, with its checksum, and say plainly when none is on disk. About now
  opens with a proper header instead of starting straight into reference tables. A colour identity (an indigo–violet primary,
  a warm accent used sparingly for the estate's top ranks and the first-run doors) replaces the generic interface blue.
- Every database transaction is now opened IMMEDIATE, so concurrent writers queue instead of one failing with "database is locked".
- Documents: RESEARCH-003, PRD-003, SECARCH-001, REQ-REVIEW-001, ENG-HANDOFF-002, QA-PLAN-002, ADR-0014 and a program
  tracker with a requirements traceability matrix that a test keeps consistent (`docs/program/`).

### Changed

- **Navigation rebuilt around one place per kind of thing** (UX-DESIGN-005 (internal)).
  A **Scan a URL** button tops the sidebar on every page. The menu is **Overview**; *Results*: **Endpoints**,
  **Machines**, **Findings**, **Inventory**; *Plan & share*: **Systems**, **Reports**. Overview keeps the scan box on
  top and adds six tiles (endpoints, machines, findings, post-quantum, inventory, next certificate expiry), the latest
  results and what to fix first. **Reports** is now the documents page: the inventory PDF and CBOM, the security, TLS
  and certificate PDFs and the CBOM of every endpoint, each machine's CBOM, the endpoint and system CSVs and the OMB
  M-23-02 files, each one click away. Machines and Findings have their own pages (they were under Inventory › Sources
  and a Reports tab); scan activity is a tab of Endpoints. Detail pages start with a breadcrumb and light up their home
  in the menu. Old addresses (`#/reports/N`, `#/hosts/N`, `#/reports?tab=findings`, …) still land.
- **Results say what happened, not only what was looked for.** A check that passed states what it confirmed ("The
  certificate has not expired", "TLS 1.0 is switched off") instead of "Certificate has expired: not found" (rules
  `eval/6`, `Check.pass`); Weaknesses groups each area into Found, Passed and Not run, with a filter for each and a
  visible Details toggle on every finding. In Configuration each TLS version says its state and whether that is right
  ("Enabled · should be off", "Disabled · good", "Disabled · should be on"), under a one-line summary of what is
  enabled; each enabled version has a "Show suites" toggle. The PDF uses the same words.
- **Reports list.** Five tiles answer the first questions (endpoints, post-quantum, TLS hygiene, findings, the next
  certificate expiry); the add, scan and export actions sit with the filter; a whole row opens its report, and each
  row has an "Open report" button; certificate expiry reads "44 days left".

- **The endpoint report is reorganised** (UX-DESIGN-004). Three tabs: **Summary** says whether the endpoint is OK and
  what to fix (a headline such as "7 things to fix", the four figures, then every finding to act on once, worst first,
  each opening to its fix, what was seen, its sources and triage; informational notes in a closed list; then one
  checklist row per area); **Details** shows what the server accepts, one card of facts and tables per area, never a
  finding card (a card names its issues and links back to them); **History**. The Findings tab is gone (its address
  opens the Summary's fix list). The header keeps *Scan again* and *Download*; copy link, rescan schedule, edit, link
  to a machine and delete are in one *More* menu. The Vulnerabilities card is one table (attack, possible here or
  not, why), without internal rule IDs.

- **The HTTP check (HSTS) is on by default**, on `serve` and on `tls scan`; `--http-checks=false` turns it off. It
  still sends one `GET /`, reads at most 8 KiB and follows no redirect; a skipped HTTP section says why.
- `CERT.UNTRUSTED` fires only when no bundled store and no private anchor trusts the chain; when stores disagree,
  `CERT.PARTIAL-TRUST` names them. `CERT.EXPIRING` scales with the certificate's lifetime (min(30 days, ⅓) medium,
  min(7 days, ⅒) high). `CERT.EXPIRED`, `CERT.UNTRUSTED` and `CERT.NAME-MISMATCH` are marked as stopping clients.
- A scan contacts only the target (asserted by test): the OS certificate verifier, which on some systems fetches
  missing intermediates, is no longer run by default.
- Database migration 7 adds the `trust_anchors` table.
- The collector may now link `crypto/x509` (and through it `net`); the rule that the collector links no network package is tightened to "only through `crypto/x509`, and no
  package of this module imports it", checked on both platforms (ADR-0015). For an overridden `--root` the host filesystem is now a traversal-resistant view, so a
  symbolic link in a tree we do not control cannot lead a sensor out of it.
- `evidence.Validate` now rejects control characters in attribute values for every kind (it accepted them before; the sensors cleaned their input, so nothing exploited it).
- A scan's final event is recorded in the same transaction as its result, so a finished scan can never be seen without its summary line.
- The old Dashboard is now **TLS overview** under Sources, and the CBOM page is no longer in the menu (its address still works). Endpoints and Hosts are views of a system.
- The default CBOM version is now 1.7 (was 1.6). Pass `--spec 1.6` to keep the old output.
- The database migrates to schema version 4 on first start. **An automatic, owner-only copy of the previous database is
  written next to it first** (`<db>.bak-v3-<time>`); if the copy cannot be made, nothing is changed.
- The `artifacts/` directory (QA/release evidence from the first milestone, under the project's pre-rename name)
  is no longer tracked in git; `.gitignore` now excludes it wholesale, matching how `testing/e2e` and the
  Makefile already treat it as regenerable, not shipped. The durable write-up of that evidence lives in
  `docs/product/` and `docs/program/` instead.
- The sidebar no longer names Offset Security under the CipherHorizon wordmark; the credit stays once, in the
  sidebar footer, where it already was.

### Removed

- The browser no longer asks for, or keeps, the API token (it was readable by scripts in session storage); browsers
  sign in instead.
- Gradient buttons, glows, the radial page wash, hover lifts and the bobbing empty-state icon.

- The TLS overview dashboard page and the old stand-alone CBOM page (PRD-005). Their addresses redirect to Reports
  and Inventory; their counts live in the Reports fleet summary and the Inventory summary.

### Fixed

- **Sign-in lockout (security).** A locked account no longer checks the password: the right password and a
  wrong one get the same generic answer, so a guesser cannot learn during the lock which guess was right, and
  guesses during a lock no longer extend it. The refusal message now covers the locked case too.
- **Sign-in rate limits behind a proxy.** Limits are counted per client address (50 failures) and per client
  and account (10), so one person's mistakes behind a shared address no longer lock everyone out. New
  `serve --trusted-proxy ADDR|CIDR` (repeatable) reads the real client from `X-Forwarded-For` for limits and
  the sign-in log; from any other peer the header is ignored. The limiter no longer empties itself when full.
- **A bug in the scanner fails one scan, not the server.** Panics in the prober (including its goroutines),
  in evaluation and in start-up re-evaluation are recovered, logged with their stack, and the scan is marked
  failed with "internal error".
- **Nothing the runner or the graph fails to do is silent any more:** store errors are logged; a projection or
  correlation that fails marks the graph stale, and it is now repaired every five minutes rather than at the
  next start.
- **Host uploads** get the import limits (nesting depth, value count, string length) before they are decoded,
  at most two large uploads are parsed at once, and stored uploads are bounded by bytes: 256 MiB per host
  (oldest dropped first) and 8 GiB in total (an upload past it is refused with 507).
- **Scale:** retention removes the graph rows of the scans and uploads it deletes instead of sweeping every
  table after each scan; correlation runs triggered at the same time are coalesced; the DROWN shared-key check
  reads an index from the graph instead of decoding every stored report on every evaluation.
- **Times sort as times.** Stored times are now always written with nine fractional digits (migration 10
  rewrites existing rows; a backup is kept), so comparisons in SQL are right within a second.
- **Queued scans survive a restart**; only scans that were running are marked failed.
- Large downloads (collector binaries, CBOMs) are no longer cut off after 60 seconds, and collector binaries
  are hashed once rather than on every request.
- `cipherhorizon import` refuses to send the token over plain `http://` to another machine
  (`--allow-plain-http` overrides). `cipherhorizon healthcheck --tls` probes an HTTPS server.
- The About page and `serve --help` described the access model from before sign-in; both now say how it works.
- `golang.org/x/text` updated to v0.39.0 (GO-2026-5970, not reachable from this code); the container's base
  images are pinned by digest.
- The Reports list showed "none" under Findings for an endpoint whose findings were all medium or low (Google: 4
  medium and 3 low). It now counts every severity, and says "No problems" only when there are none. The database
  gains low and informational counts (migration 8, filled from stored evaluations; a backup is kept as for every
  migration).

- A Vulnerabilities section showed a green "Good" while listing an attack as exposed (LUCKY13 on CBC suites, whose
  finding is informational). Such a section is now "Needs attention", and each attack line states its result
  ("Possible: the server accepts CBC suites…" / "Needs TLS 1.0 with CBC suites; not seen on this server.") instead
  of only its condition, which read like a finding ("BEAST — TLS 1.0 with CBC suites"). Rules are `eval/4`; on
  start the server re-evaluates each endpoint's latest result made by older rules, so existing reports change
  without a rescan.
- Finding details named the same cipher suite once per protocol version ("3DES, 3DES, 3DES"); they now name each
  suite once and say which versions accept it.
- A failed scan with no earlier result showed an empty chart around the error. It now shows one card: why the scan
  failed in plain words (nothing listening, name does not resolve, no answer, not TLS), the technical message, and
  *Scan again*.

- A scan could be seen as finished a moment before its certificates and proposed joins were derived from it; they are now derived in the same transaction as the result.
- The About page's brand mark was invisible (built with the HTML-element builder instead of the SVG one, so
  nothing rendered inside its gradient tile); fixed as part of the new mark.


### Added (to 2026-09-26)

- **Windows collector, stage 2: native cryptography** (stage-2-report (internal), ADR-0013): a new
  `windows-cng` sensor **asks Windows** what it provides: the CNG algorithm registry and providers, key storage
  providers and legacy CSPs, with each algorithm attributed to the provider that offers it (`capable`, `probed`).
  Post-quantum parameter sets (ML-KEM 512/768/1024, ML-DSA 44/65/87) are confirmed by asking Windows to accept them,
  which generates an ephemeral in-memory key pair per parameter set (never exported or stored), limited to those two
  families. Only the in-box software key storage provider is ever opened; Platform/TPM, Smart Card, Passport, Pluton and
  third-party providers are listed by name and never loaded. The sensor runs only for a live Windows host, never for a
  `--root` override or an image.
- A new platform package, `internal/winapi`, holds every Windows cryptography call (hand-written, bounded, reviewed:
  stage-2-security-review (internal)); the architecture test now allows only it and `hostinfo` to use
  `unsafe` or `x/sys/windows`.
- Catalogue: SHA-1, MD5, MD4, MD2, SHA3-256/384/512, RC4, RC2, DES, 3DES and the ML-KEM and ML-DSA families, with OIDs
  read from their sources. Retired algorithms carry a **cited classical status** (RFCs 6149, 6150, 6151, 6194, 7465, FIPS
  46-3 withdrawal, NIST's 2017 TDEA notice), kept apart from the post-quantum verdict; an algorithm with no verdict must
  say why, and a test enforces it.
- UI: a "Retired or broken algorithms" card on the host page, and the sensor named "Windows cryptography (CNG)".
- `testing/hostdiscovery/compare-cng.ps1`: an independent oracle for the native inventory (C# P/Invoke, `certutil`).

- Host inventory: plugin registry and collector interface, an `apt` collector, a CycloneDX 1.6 CBOM builder
  with closed-vocabulary enforcement, cited post-quantum algorithm verdicts (`internal/pqc`), a one-shot CLI
  (`cipherhorizon run`).
- Active TLS/SSL scanner (`cipherhorizon tls scan`): an own TLS/SSLv2 wire-protocol implementation
  (`internal/tlsprobe/wire`), so it can probe what a linked TLS library cannot (SSLv2/3, export/NULL/anonymous
  suites, arbitrary key-exchange groups); protocol version detection, full cipher-suite and group enumeration
  including post-quantum hybrids (`X25519MLKEM768` and others), certificate retrieval and trust/name checks,
  IANA registries generated from the official CSVs.
- Evaluation (`internal/eval`): cited findings, a PQC readiness level (L0-L4) with harvest-now-decrypt-later
  exposure, a TLS hygiene score (0-100, five bands) derived only from the findings on a result, scan-to-scan
  diff. Both scales are this project's own and share no terminology or tables with another scanner's rating.
- **CBOM export for TLS endpoints** (`cipherhorizon tls scan --cbom`): turns an active scan into a CycloneDX
  1.6 CBOM (protocols, cipher suites, key-exchange groups including hybrid post-quantum combiners,
  certificates), PQC-annotated the same way a host inventory's CBOM is.
- Web server and UI (`cipherhorizon serve`): a JSON API, a scan runner and scheduler, SQLite storage,
  loopback-by-default with token auth and CSRF/SSRF protections, and a dependency-free web UI (dashboard,
  endpoints, scans, hosts, about) embedded in the binary.
- `cmd/demo-targets`: development-only servers of known TLS posture, for trying the product and for QA without
  scanning a third party.
- A browser end-to-end test (`testing/e2e/journey.mjs`) and a live security check script
  (`testing/e2e/security.sh`), both run in CI.

- Release engineering: tag-triggered release workflow (GoReleaser archives for Linux/macOS/Windows on
  amd64/arm64, SHA-256 checksums, SBOMs, keyless cosign signature, build-provenance attestation, multi-arch
  distroless container image on GHCR), CI expanded (Windows/macOS tests, govulncheck, release dry run), CodeQL,
  dependency review, Dependabot, `Makefile`, `cipherhorizon version` reporting commit and build date, and the
  branching/release/distribution documentation under `docs/engineering`.
- UI polish: a restrained motion system (one-shot page and tab entrance, chart draw-in, count-up figures,
  animated dialogs and toasts, live-state indicators) that honours `prefers-reduced-motion` and never replays on
  the timed refreshes, a copy-to-clipboard control on certificate serials and fingerprints, and the running
  version in the sidebar.

- Endpoint CBOM model, reworked after review (see `docs/cbom-model.md`): bulk ciphers are key-size-and-mode
  variants with NIST OIDs (`AES-128-GCM`, `AES-256-CBC`, ...) instead of one `AES`; a certificate's
  `subjectPublicKeyRef` now points at a `related-crypto-material` public key with its size and algorithm
  (`RSA-2048`, `ECDSA-P256`) rather than at an algorithm; the endpoint depends on its protocols and certificates;
  certificates carry their chain role; the negotiated flag now covers the negotiated suite's cipher, key exchange
  and authentication; and the document states what its edges mean.

- Host discovery rebuilt as an **evidence pipeline** (host-discovery-program (internal), ADR-0001 to ADR-0010):
  sensors observe and never infer; capability is applied afterwards from cited knowledge; no claim is stronger than
  the weakest evidence it rests on; the document states its coverage, blind spots and privilege. `cipherhorizon run`
  now also works on **Windows** (`pe-files` sensor: loose crypto libraries such as a bundled OpenSSL, read from
  their version resource by a hand-written, fuzzed PE reader; no key or credential file is ever opened), warns when
  it runs without Administrator/root (results may be incomplete), and has `--redact-host`. Debian/Ubuntu output is
  unchanged (proven against the frozen pre-refactor output).
- `docs/decisions` (architecture decision records), `testing/hostdiscovery` (ground-truth scripts) and
  `artifacts/agent-*`, `gate-decision-level-1.md` (the research, review and test record).

- **`cipherhorizon-collector`**: a separate ~4 MB program for endpoints (`run`, `plugins`, `version` only) that links no
  web server, database, TLS scanner or HTTP/TLS client, enforced by a test (ADR-0011). Published for the same six
  platforms next to the full product. The TLS CBOM builder moved to `internal/tlscbom` and the UUID library was
  replaced by `crypto/rand`, which removed the scanner and the network package from the collector's dependency set.

- **A guided first run.** The empty dashboard now offers two clear ways to begin (check a server's TLS, inventory
  a machine); the Hosts page teaches the three-step collector loop with copyable Linux and Windows commands and an
  upload command for automation; the dashboard states one **next step** chosen from the data; the servers' and the
  collector's command-line output ends by saying what to do next.
- **Inventory coverage on the host page.** The privilege tier, operating system, per-sensor result, unreadable
  locations and blind spots the collector records are now shown (and on the Hosts list as *Full access* / *Limited
  access* / *Not recorded*), with a plain route to re-run with full rights. A CBOM that records none of this is
  shown as *Not recorded*, never as complete.
- A design refinement in the spirit of calm, clear interfaces: softer surfaces and shadows, larger radii, quieter
  navigation, six KPI cards as three by two (two per row on a phone), disclosure for long rationale, and
  jargon explained where it first appears. Tokens and new components only; the strict CSP and every route are
  unchanged, and `#/endpoints` now also opens the endpoints page.
- The audit record: `docs/audit` (security audit, usability audit, gap analysis, UI direction, PM decision,
  QA report, release gate).

### Security (to 2026-09-26)

- The SQLite database (and its `-wal`/`-shm` files) is created owner-only (`0600`) and an existing one is
  tightened on start; the collector's CBOM file is written `0600` (POSIX).
- Access tokens shorter than 16 characters are refused at start; failed authentication is logged (method, path,
  remote address, never the value) and delayed 250 ms.
- The SSRF guard also refuses `0.0.0.0/8` and NAT64 (`64:ff9b::/96`) spellings of blocked IPv4 addresses.
- Host names on upload must be printable UTF-8 without control or bidirectional-override characters.
- `Permissions-Policy` is sent on every response; workflow checkouts no longer persist the job token.

### Changed (to 2026-09-26)

- Host components now include providers (`library`, `cipherhorizon:provider-kind`); "software components" on a Windows
  host therefore counts them.

- Knowledge table revision 2: a file that only uses a family's implementation is no longer credited with the
  family's algorithms (Windows loose files only; Debian output is unchanged and tested against the frozen goldens).
- Project renamed from the working name `cbom-scan` to **CipherHorizon**, to avoid any confusion with a
  specific document type ("a CBOM") and to give the whole platform (inventory, TLS scanning, readiness,
  posture) one name.
- The TLS rating was redesigned from an SSL-Labs-style A-F letter grade to **TLS hygiene**, a 0-100 score
  derived only from a result's own cited findings, with its own bands (Strong/Sound/Fair/Weak/Broken) and no
  shared terminology or scoring tables with any other scanner's rating.

### Known limitations

- **Machines:** the host collector has run on Windows (standard user) and in fixture and shim tests for Linux; it has
  not run on a live Linux host or with Administrator/root rights. macOS machines are not inventoried. The native
  Windows inventory (`windows-cng`) has run on one Windows 11 machine only, and states what Windows offers, not what is
  enabled or used.
- **TLS:** validated against hermetic test servers and, for trust, against OpenSSL; a matrix of real TLS stacks
  (nginx, Apache, Postfix) is not yet recorded. No active vulnerability probes (Heartbleed, ROBOT), by design.
- **SSH:** checked against real OpenSSH 9.2 and 10.0. Servers that offer only `diffie-hellman-group18-sha512`,
  group exchange or sntrup761 are judged on their algorithm lists; their host keys are not fetched. One SSH
  baseline ships; BSI TR-02102-4 is planned. SSH clients are not audited.
- **Storage:** SQLite only. Up to 50 snapshots of up to 32 MiB are kept per machine; there is no overall storage
  budget yet.

[Unreleased]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.11.2...HEAD
[0.11.2]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.11.1...v0.11.2
[0.11.1]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/offsetsecurity/cipherhorizon/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/offsetsecurity/cipherhorizon/releases/tag/v0.1.0
