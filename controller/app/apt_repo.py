"""
The agent's apt repository, so Debian and Ubuntu hosts install and
update the agent's .deb (agent-linux/packaging/build-deb.sh) with apt,
signed by this controller as its dnf repo is (app/repo_signing.py).

It is a flat repository in REPO_DIR/apt, served at /repo/apt:

    deb [signed-by=/usr/share/keyrings/kite-agent.gpg] https://<controller>/repo/apt ./

with the index apt reads beside the packages: Packages and Packages.gz,
Release listing their checksums, and Release signed twice, as InRelease
(clear-signed, what current apt fetches) and Release.gpg (detached, for
older apt). The signing key is the dnf repo's own, made once in
repo_signing.KEY_DIR, and published here as the binary keyring
kite-agent.gpg that `signed-by` names. A host checks the index against
that key and each package against the index's SHA256, so, as with dnf,
the controller's self-signed HTTPS certificate isn't what keeps a
tampered package out.

The index is built here from the packages themselves (a .deb is an ar
archive holding control.tar.xz), so the only tool needed is gpg, which
the dnf repo already needs. Every start (and `python -m app.apt_repo`
after copying a .deb in by hand) rebuilds it and signs it again when a
package was added, removed or replaced, or a signature is missing.
"""
import gzip
import hashlib
import io
import lzma
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path

from . import repo_signing
from .agent_releases import REPO_DIR

APT_DIR = REPO_DIR / "apt"
URL_PATH = "/repo/apt"
KEYRING = "kite-agent.gpg"
INDEX_FILES = ("Packages", "Packages.gz")
SIGNATURES = ("InRelease", "Release.gpg")
# apt refuses SHA-1 signatures; name the digest rather than rely on gpg's default.
DIGEST = "SHA512"


def debs(apt_dir: Path = None) -> list:
    """The packages in the repo, by name."""
    return sorted((apt_dir or APT_DIR).glob("*.deb"))


def _ar_members(body: bytes) -> dict:
    """{name: bytes} of an ar archive: 60-byte headers, each body padded to an even length."""
    if not body.startswith(b"!<arch>\n"):
        raise ValueError("not a .deb (no ar header)")
    members, pos = {}, 8
    while pos + 60 <= len(body):
        header = body[pos:pos + 60]
        name = header[:16].decode("ascii", "replace").strip().rstrip("/")
        size = int(header[48:58])
        members[name] = body[pos + 60:pos + 60 + size]
        pos += 60 + size + (size % 2)
    return members


def read_control(deb: bytes) -> str:
    """The package's control file, as text."""
    members = _ar_members(deb)
    for name, opener in (("control.tar.xz", lzma.decompress), ("control.tar.gz", gzip.decompress),
                         ("control.tar", bytes)):
        if name in members:
            raw = opener(members[name])
            break
    else:
        found = ", ".join(n for n in members if n.startswith("control.")) or "none"
        raise ValueError(f"no control archive this can read (found {found}; build with xz)")
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for member in tar.getmembers():
            if member.name in ("control", "./control") and member.isfile():
                return tar.extractfile(member).read().decode("utf-8")
    raise ValueError("no control file in the control archive")


def packages_index(apt_dir: Path = None) -> tuple:
    """
    (Packages text, [package names], {name: reason} for packages left out).
    One stanza per readable package, in name order, so the same packages
    always give the same index.
    """
    stanzas, included, skipped = [], [], {}
    for path in debs(apt_dir):
        body = path.read_bytes()
        try:
            control = read_control(body).strip()
        except (ValueError, tarfile.TarError, lzma.LZMAError, OSError, EOFError) as e:
            skipped[path.name] = str(e)
            continue
        fields = [
            control,
            f"Filename: {path.name}",
            f"Size: {len(body)}",
            f"MD5sum: {hashlib.md5(body).hexdigest()}",
            f"SHA1: {hashlib.sha1(body).hexdigest()}",
            f"SHA256: {hashlib.sha256(body).hexdigest()}",
        ]
        stanzas.append("\n".join(fields) + "\n")
        included.append(path.name)
    return "\n".join(stanzas), included, skipped


def release_text(files: dict, now: datetime = None) -> str:
    """The Release file for the index `files` ({name: bytes})."""
    now = now or datetime.now(timezone.utc)
    lines = ["Origin: kite", "Label: kite agent", "Date: " + now.strftime("%a, %d %b %Y %H:%M:%S UTC")]
    for title, algo in (("MD5Sum", hashlib.md5), ("SHA256", hashlib.sha256)):
        lines.append(f"{title}:")
        lines += [f" {algo(data).hexdigest()} {len(data)} {name}" for name, data in sorted(files.items())]
    return "\n".join(lines) + "\n"


def _gzip(data: bytes) -> bytes:
    """Gzip with no timestamp, so the same Packages always gives the same Packages.gz."""
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as f:
        f.write(data)
    return out.getvalue()


def sign_apt_repo(apt_dir: Path = None) -> dict:
    """
    Rebuild the index from the packages in the repo and sign it with
    this controller's key, when anything changed. Returns
    {"key": id, "packages": [names], "skipped": {name: reason}, "updated": bool};
    raises RuntimeError when gpg is missing or fails.
    """
    apt_dir = apt_dir or APT_DIR
    if not shutil.which("gpg"):
        raise RuntimeError("can't sign the agent apt repo: gpg not installed (dnf install -y gnupg2)")
    kid = repo_signing.ensure_key()
    apt_dir.mkdir(parents=True, exist_ok=True)
    keyring = repo_signing._run(["gpg", "--batch", "--export", kid], text=False)
    key_changed = _write_if_changed(apt_dir / KEYRING, keyring)

    text, included, skipped = packages_index(apt_dir)
    packages = text.encode()
    index = {"Packages": packages, "Packages.gz": _gzip(packages)}
    changed = any([_write_if_changed(apt_dir / name, data) for name, data in index.items()])
    release = apt_dir / "Release"
    stale = key_changed or changed or not release.exists() or \
        any(not (apt_dir / s).exists() or (apt_dir / s).stat().st_mtime < release.stat().st_mtime for s in SIGNATURES)
    if stale:
        release.write_text(release_text(index))
        for name in SIGNATURES:
            (apt_dir / name).unlink(missing_ok=True)
        sign = ["gpg", "--batch", "--yes", "--digest-algo", DIGEST, "-u", kid]
        repo_signing._run(sign + ["--clearsign", "-o", str(apt_dir / "InRelease"), str(release)])
        repo_signing._run(sign + ["--armor", "--detach-sign", "-o", str(apt_dir / "Release.gpg"), str(release)])
    return {"key": kid, "packages": included, "skipped": skipped, "updated": stale}


def _write_if_changed(path: Path, data: bytes) -> bool:
    try:
        if path.read_bytes() == data:
            return False
    except OSError:
        pass
    path.write_bytes(data)
    return True


def apt_repo_signed(apt_dir: Path = None) -> bool:
    """Whether hosts can check signatures: the keyring and a signed index are published."""
    apt_dir = apt_dir or APT_DIR
    return all((apt_dir / name).is_file() for name in (KEYRING, "Release") + SIGNATURES)


if __name__ == "__main__":   # after copying a .deb in by hand: python -m app.apt_repo
    result = sign_apt_repo()
    for name, why in result["skipped"].items():
        print(f"left out {name}: {why}")
    print(f"key {result['key']}; {len(result['packages'])} package(s); "
          f"{'index rebuilt and signed' if result['updated'] else 'index already up to date'}")
