#!/usr/bin/env bash
# Builds the kite-agent .deb for Debian and Ubuntu. Needs dpkg-deb, which
# every Debian-family host has (and Rocky has from EPEL: dnf install dpkg).
#
#   bash packaging/build-deb.sh                 # .deb lands in packaging/out/
#   OUT=/some/dir bash packaging/build-deb.sh   # ...or there
#
# The counterpart of build.sh: the same files in the same places as the
# RPM, so the two install the same agent. The version is agent.py's own
# AGENT_VERSION, so the package can't drift from the code it carries.
#
# One package for every Debian and Ubuntu release: Architecture all, and
# an xz payload. Ubuntu's dpkg-deb defaults to zstd, which the dpkg on
# Debian 11 and older Ubuntu can't read.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # .../agent-linux/packaging
PARENT="$(dirname "$HERE")"                              # .../agent-linux
OUT="${OUT:-$HERE/out}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

VERSION="$(sed -n 's/^AGENT_VERSION = "\([0-9.]*\)"$/\1/p' "$PARENT/agent.py")"
if [[ -z "$VERSION" ]]; then
  echo "no AGENT_VERSION found in $PARENT/agent.py" >&2
  exit 1
fi

ROOT="$STAGE/kite-agent"
install -d -m 755 "$ROOT/DEBIAN" "$ROOT/opt/kite-agent" "$ROOT/usr/lib/systemd/system"
install -d -m 700 "$ROOT/etc/kite" "$ROOT/var/lib/kite"
install -m 755 "$PARENT/agent.py" "$PARENT/enroll.py" "$ROOT/opt/kite-agent/"
install -m 644 "$PARENT/kite-agent.service" "$ROOT/usr/lib/systemd/system/"
sed "s/@VERSION@/$VERSION/" "$HERE/debian/control.in" > "$ROOT/DEBIAN/control"
for script in postinst prerm postrm; do
  install -m 755 "$HERE/debian/$script" "$ROOT/DEBIAN/$script"
done

mkdir -p "$OUT"
DEB="$OUT/kite-agent_${VERSION}-1_all.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$DEB" >/dev/null
echo "$DEB"
