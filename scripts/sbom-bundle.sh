#!/usr/bin/env bash
# The software bills of materials of a release in one file, instead of a .sbom.json beside every download
# (17 of the release page's files were SBOMs). GoReleaser runs it from dist/ once the archives and Linux
# packages exist (.goreleaser.yaml, sboms: artifacts: any), so checksums.txt and its signature cover the
# result like any other file.
#   scripts/sbom-bundle.sh VERSION     writes cipherhorizon_VERSION_sboms.zip in the current folder
# Inside: one SPDX JSON document per archive and package, named as before: <file>.sbom.json.
set -euo pipefail

version="${1:-}"
[ -n "$version" ] || { echo "usage: $0 VERSION (run from dist/)" >&2; exit 2; }
for tool in syft zip; do
  command -v "$tool" >/dev/null || { echo "$0: $tool is not installed" >&2; exit 1; }
done

out="cipherhorizon_${version}_sboms.zip"
shopt -s nullglob
files=()
for f in *.tar.gz *.zip *.deb *.rpm; do
  [ "$f" = "$out" ] || files+=("$f")
done
[ "${#files[@]}" -gt 0 ] || { echo "$0: no archives or packages in $(pwd)" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for f in "${files[@]}"; do
  syft "$f" --quiet --output "spdx-json=$work/$f.sbom.json"
done
rm -f "$out"
# -X: no extra file attributes, -j: no folders inside, -q: one line of output is ours.
(cd "$work" && zip -q -X -j "$OLDPWD/$out" ./*.sbom.json)
echo "$out: SBOMs of ${#files[@]} files"
