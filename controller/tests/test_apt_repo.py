"""
app/apt_repo.py: the controller's apt repository for the agent's .deb,
indexed from the packages themselves and signed with the dnf repo's key.
The signing tests need gpg, and the last one checks the result with the
real apt (both installed on CI's Ubuntu runners); the rest runs anywhere.
"""
import gzip
import io
import shutil
import subprocess
import tarfile
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from app import apt_repo, repo_signing


def _tar_xz(files: dict) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:xz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def _ar(members) -> bytes:
    body = b"!<arch>\n"
    for name, data in members:
        body += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode() + data
        if len(data) % 2:
            body += b"\n"
    return body


def make_deb(version="1.2.0", control_name="control.tar.xz") -> bytes:
    control = (f"Package: kite-agent\nVersion: {version}-1\nArchitecture: all\n"
               "Maintainer: kite <kite@localhost>\nDescription: test agent\n").encode()
    archive = _tar_xz({"./control": control})
    return _ar([("debian-binary", b"2.0\n"), (control_name, archive), ("data.tar.xz", _tar_xz({}))])


@pytest.fixture
def apt_dir(tmp_path):
    d = tmp_path / "repo" / "apt"
    d.mkdir(parents=True)
    return d


def test_the_control_file_is_read_from_the_package():
    assert apt_repo.read_control(make_deb("1.2.0")).startswith("Package: kite-agent\nVersion: 1.2.0-1\n")


def test_a_package_it_cannot_read_is_left_out_and_named(apt_dir):
    (apt_dir / "kite-agent_1.2.0-1_all.deb").write_bytes(make_deb("1.2.0"))
    (apt_dir / "kite-agent_1.3.0-1_all.deb").write_bytes(make_deb("1.3.0", control_name="control.tar.zst"))
    (apt_dir / "broken_all.deb").write_bytes(b"not an archive")
    text, included, skipped = apt_repo.packages_index(apt_dir)
    assert included == ["kite-agent_1.2.0-1_all.deb"]
    assert "build with xz" in skipped["kite-agent_1.3.0-1_all.deb"]
    assert "ar header" in skipped["broken_all.deb"]
    assert text.count("Package: kite-agent") == 1


def test_the_index_lists_each_package_with_its_checksums(apt_dir):
    deb = make_deb("1.2.0")
    (apt_dir / "kite-agent_1.2.0-1_all.deb").write_bytes(deb)
    text, _, _ = apt_repo.packages_index(apt_dir)
    import hashlib
    assert "Filename: kite-agent_1.2.0-1_all.deb\n" in text
    assert f"Size: {len(deb)}\n" in text
    assert f"SHA256: {hashlib.sha256(deb).hexdigest()}\n" in text
    # the same packages always give the same index
    assert apt_repo.packages_index(apt_dir)[0] == text


def test_release_lists_the_index_files_by_checksum():
    files = {"Packages": b"abc", "Packages.gz": b"defg"}
    text = apt_repo.release_text(files, datetime(2026, 12, 26, 7, 0, tzinfo=timezone.utc))
    assert "Date: Sat, 26 Dec 2026 07:00:00 UTC\n" in text
    assert " ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad 3 Packages\n" in text
    assert text.index("MD5Sum:") < text.index("SHA256:")


def test_without_gpg_the_repo_stays_unsigned_and_says_why(apt_dir):
    (apt_dir / "kite-agent_1.2.0-1_all.deb").write_bytes(make_deb())
    with patch("app.apt_repo.shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="gnupg2"):
            apt_repo.sign_apt_repo(apt_dir)
    assert not apt_repo.apt_repo_signed(apt_dir)


needs_gpg = pytest.mark.skipif(not shutil.which("gpg"), reason="needs gpg")


@pytest.fixture
def signing(tmp_path):
    with patch.object(repo_signing, "KEY_DIR", tmp_path / "signing"):
        yield tmp_path / "signing"


@needs_gpg
def test_signs_the_index_with_the_dnf_repos_key(apt_dir, signing):
    (apt_dir / "kite-agent_1.2.0-1_all.deb").write_bytes(make_deb())
    result = apt_repo.sign_apt_repo(apt_dir)
    assert result["key"] == repo_signing.key_id()
    assert result["packages"] == ["kite-agent_1.2.0-1_all.deb"] and result["updated"]
    assert apt_repo.apt_repo_signed(apt_dir)
    assert gzip.decompress((apt_dir / "Packages.gz").read_bytes()) == (apt_dir / "Packages").read_bytes()
    # both signatures check out against the published keyring, as apt checks them
    keyring = str(apt_dir / apt_repo.KEYRING)
    gpgv = ["gpg", "--homedir", str(signing.parent / "verify"), "--no-default-keyring", "--keyring", keyring]
    (signing.parent / "verify").mkdir(mode=0o700)
    assert subprocess.run(gpgv + ["--verify", str(apt_dir / "InRelease")], capture_output=True).returncode == 0
    assert subprocess.run(gpgv + ["--verify", str(apt_dir / "Release.gpg"), str(apt_dir / "Release")],
                          capture_output=True).returncode == 0
    assert (apt_dir / "Release.gpg").read_text().startswith("-----BEGIN PGP SIGNATURE-----")


@needs_gpg
def test_signs_again_only_when_the_packages_change(apt_dir, signing):
    (apt_dir / "kite-agent_1.2.0-1_all.deb").write_bytes(make_deb("1.2.0"))
    apt_repo.sign_apt_repo(apt_dir)
    before = (apt_dir / "InRelease").read_bytes()
    again = apt_repo.sign_apt_repo(apt_dir)
    assert not again["updated"] and (apt_dir / "InRelease").read_bytes() == before

    (apt_dir / "kite-agent_1.3.0-1_all.deb").write_bytes(make_deb("1.3.0"))
    added = apt_repo.sign_apt_repo(apt_dir)
    assert added["updated"] and added["packages"] == ["kite-agent_1.2.0-1_all.deb", "kite-agent_1.3.0-1_all.deb"]
    assert "Version: 1.3.0-1" in (apt_dir / "Packages").read_text()

    (apt_dir / "Release.gpg").unlink()
    assert apt_repo.sign_apt_repo(apt_dir)["updated"] and apt_repo.apt_repo_signed(apt_dir)


@needs_gpg
@pytest.mark.skipif(not shutil.which("apt-get"), reason="needs apt-get")
def test_apt_accepts_the_repo_and_refuses_a_tampered_index(apt_dir, signing, tmp_path):
    (apt_dir / "kite-agent_1.2.0-1_all.deb").write_bytes(make_deb("1.2.0"))
    apt_repo.sign_apt_repo(apt_dir)
    state = tmp_path / "apt"
    (state / "lists" / "partial").mkdir(parents=True)
    (state / "cache" / "archives" / "partial").mkdir(parents=True)
    sources = state / "kite.list"
    sources.write_text(f"deb [signed-by={apt_dir / apt_repo.KEYRING}] file:{apt_dir} ./\n")
    opts = ["-o", f"Dir::Etc::SourceList={sources}", "-o", "Dir::Etc::SourceParts=/dev/null",
            "-o", f"Dir::State::Lists={state / 'lists'}", "-o", f"Dir::Cache={state / 'cache'}",
            "-o", "Debug::NoLocking=1", "-o", "APT::Sandbox::User=" + __import__("getpass").getuser()]

    def update():
        shutil.rmtree(state / "lists")
        (state / "lists" / "partial").mkdir(parents=True)
        return subprocess.run(["apt-get", *opts, "update"], capture_output=True, text=True, timeout=120)

    first = update()
    assert first.returncode == 0 and "GPG error" not in first.stdout + first.stderr, first.stdout + first.stderr
    policy = subprocess.run(["apt-cache", *opts, "policy", "kite-agent"], capture_output=True, text=True).stdout
    assert "Candidate: 1.2.0-1" in policy, policy

    inrelease = apt_dir / "InRelease"
    inrelease.write_text(inrelease.read_text().replace("Label: kite agent", "Label: someone else"))
    tampered = update()
    assert "BADSIG" in tampered.stdout + tampered.stderr
    policy = subprocess.run(["apt-cache", *opts, "policy", "kite-agent"], capture_output=True, text=True).stdout
    assert "1.2.0-1" not in policy


def test_the_console_manifest_lists_the_apt_repo(client, apt_dir, logged_in, monkeypatch):
    monkeypatch.setattr(apt_repo, "APT_DIR", apt_dir)
    logged_in("admin")
    entry = [a for a in client.get("/download/agents").json() if a["platform"] == "debian"][0]
    assert entry["available"] is False and entry["build_command"] == "agent-linux/packaging/build-deb.sh"
    for v in ("1.2.0", "1.10.0", "1.9.0"):
        (apt_dir / f"kite-agent_{v}-1_all.deb").write_bytes(make_deb(v))
    entry = [a for a in client.get("/download/agents").json() if a["platform"] == "debian"][0]
    assert entry["available"] is True and entry["filename"] == "kite-agent_1.10.0-1_all.deb"
    assert entry["url"] == "/repo/apt" and entry["signed"] is False
