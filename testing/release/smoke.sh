#!/usr/bin/env bash
# Tries one platform's downloads from a release build the way a person would, on a machine of that kind
# (CI's "downloads" job runs it on Linux, Windows and macOS, each on Intel/AMD and on Arm):
#   1. the archive and the collector archive match checksums.txt;
#   2. the program starts and is the build for this system;
#   3. the server starts over HTTPS, answers its health check and serves the web pages;
#   4. a TLS scan of that server and an SSH scan of github.com complete;
#   5. the collector inventories this machine and writes a CycloneDX CBOM.
#
#   testing/release/smoke.sh DIST GOOS GOARCH      e.g. testing/release/smoke.sh dist linux arm64
# Needs bash, curl, openssl, tar or unzip, and sha256sum or shasum.
set -euo pipefail

dist="${1:-}" goos="${2:-}" goarch="${3:-}"
[ -d "$dist" ] && [ -n "$goos" ] && [ -n "$goarch" ] || { echo "usage: $0 DIST GOOS GOARCH" >&2; exit 2; }
dist="$(cd "$dist" && pwd)"

ext=tar.gz exe=""
if [ "$goos" = windows ]; then ext=zip exe=".exe"; fi
shopt -s nullglob
main=("$dist"/cipherhorizon_*_"${goos}_${goarch}.$ext")
col=("$dist"/cipherhorizon-collector_*_"${goos}_${goarch}.$ext")
[ "${#main[@]}" -eq 1 ] && [ "${#col[@]}" -eq 1 ] || { echo "FAIL: expected one program and one collector archive for $goos/$goarch in $dist" >&2; exit 1; }

work="$(mktemp -d)"
pid=""
cleanup() {
  [ -z "$pid" ] || kill "$pid" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

step "machine: $(uname -s) $(uname -m); testing ${main[0]##*/} and ${col[0]##*/}"

step "1. checksums"
(
  cd "$dist"
  grep -E "  (${main[0]##*/}|${col[0]##*/})\$" checksums.txt > "$work/sums"
  [ "$(wc -l < "$work/sums")" -eq 2 ] || { echo "FAIL: checksums.txt does not list both archives" >&2; exit 1; }
  if command -v sha256sum >/dev/null; then sha256sum --check "$work/sums"; else shasum -a 256 --check "$work/sums"; fi
)

unpack() { # archive dir
  mkdir -p "$2"
  if [ "$ext" != zip ]; then
    tar -xzf "$1" -C "$2"
  elif command -v unzip >/dev/null; then
    unzip -q "$1" -d "$2"
  else
    # GitHub's Windows runners have no unzip in Git Bash; Windows' own tar.exe (bsdtar) reads zip files.
    "${SYSTEMROOT:-C:\\Windows}/System32/tar.exe" -xf "$1" -C "$2"
  fi
}
unpack "${main[0]}" "$work/main"
unpack "${col[0]}" "$work/col"
ch="$work/main/cipherhorizon$exe"
collector="$work/col/cipherhorizon-collector$exe"

step "2. the program starts and is the $goos/$goarch build"
v="$("$ch" version | head -1)"
echo "$v"
case "$v" in *" $goos/$goarch)"*) ;; *) fail "version does not name $goos/$goarch" ;; esac
"$collector" version | head -1

step "3. the server over HTTPS: health check and web pages"
# A throwaway certificate for this test only. MSYS_NO_PATHCONV stops Git Bash on Windows rewriting -subj
# as a path, so the files are named relative to the work folder.
(cd "$work" && MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -keyout key.pem -out cert.pem > openssl.log 2>&1) || { cat "$work/openssl.log" >&2; fail "openssl could not make a certificate"; }
port=18443
token="smoke-test-token-$RANDOM$RANDOM-0123456789abcdef"
"$ch" serve --addr "127.0.0.1:$port" --db "$work/smoke.db" --tls-cert "$work/cert.pem" --tls-key "$work/key.pem" \
  --token "$token" > "$work/serve.log" 2>&1 &
pid=$!
up=""
for _ in $(seq 1 100); do
  if curl -sfk "https://127.0.0.1:$port/api/v1/health" > "$work/health.json"; then up=1; break; fi
  sleep 0.2
done
[ -n "$up" ] || { cat "$work/serve.log" >&2; fail "the server did not answer its health check"; }
cat "$work/health.json"; echo
curl -sfk "https://127.0.0.1:$port/" > "$work/index.html" || fail "GET / failed"
grep -q "CipherHorizon" "$work/index.html" || fail "GET / is not the CipherHorizon page"
echo "GET / served the web page ($(wc -c < "$work/index.html") bytes)"

step "4a. a TLS scan of that server"
# Exit 0 only: 2 would mean the scan was incomplete. The JSON is read with its white space removed.
"$ch" tls scan --json "127.0.0.1:$port" > "$work/tls.json" || fail "tls scan exited $?"
tr -d ' \t\r\n' < "$work/tls.json" > "$work/tls.min"
grep -q '{"version":"TLSv1.3","code":772,"supported":true' "$work/tls.min" || fail "the scan did not find TLS 1.3 on the server"
grep -q '"certificates":\[{' "$work/tls.min" || fail "the scan did not read the server's certificate"
echo "tls scan: complete, TLS 1.3 and the certificate seen ($(wc -c < "$work/tls.json") bytes of JSON)"

step "4b. an SSH scan of github.com"
"$ch" ssh scan --json github.com > "$work/ssh.json" || fail "ssh scan exited $?"
tr -d ' \t\r\n' < "$work/ssh.json" > "$work/ssh.min"
grep -q '"hostKeys":\[{"type":"ssh-' "$work/ssh.min" || fail "the SSH scan did not read github.com's host keys"
grep -q '"verified":true' "$work/ssh.min" || fail "no host key signature verified"
echo "ssh scan: complete, host keys read and verified ($(wc -c < "$work/ssh.json") bytes of JSON)"

kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
pid=""

step "5. the collector inventories this machine"
# Exit 2 is "result produced, but incomplete": expected without administrator rights.
rc=0
"$collector" run -o "$work/cbom.json" || rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] || fail "collector run exited $rc"
grep -q '"bomFormat": *"CycloneDX"' "$work/cbom.json" || fail "the collector did not write a CycloneDX CBOM"
echo "collector run: exit $rc, CBOM of $(wc -c < "$work/cbom.json") bytes"

printf '\nOK: %s/%s downloads work\n' "$goos" "$goarch"
