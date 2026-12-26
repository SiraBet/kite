"""
The Debian/Ubuntu package (packaging/build-deb.sh): what it holds, and
what its maintainer scripts do on install, upgrade and removal.

The build needs dpkg-deb and is skipped without it. The maintainer
scripts run for real, with systemctl and python3 replaced by stubs on
PATH that record how they were called.
"""
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent          # agent-linux/
PACKAGING = HERE / "packaging"
SCRIPTS = PACKAGING / "debian"


def _agent_version():
    return re.search(r'^AGENT_VERSION = "([^"]+)"', (HERE / "agent.py").read_text(), re.M).group(1)


@pytest.fixture(scope="module")
def deb(tmp_path_factory):
    if not shutil.which("dpkg-deb"):
        pytest.skip("dpkg-deb isn't installed")
    out = tmp_path_factory.mktemp("deb")
    built = subprocess.run(["bash", str(PACKAGING / "build-deb.sh")], env=dict(os.environ, OUT=str(out)),
                           capture_output=True, text=True, timeout=120)
    assert built.returncode == 0, built.stderr
    path = Path(built.stdout.strip().splitlines()[-1])
    assert path.parent == out
    return path


def _field(deb, name):
    return subprocess.run(["dpkg-deb", "-f", str(deb), name], capture_output=True, text=True,
                          check=True).stdout.strip()


def test_the_package_carries_the_agents_own_version(deb):
    version = _agent_version()
    assert deb.name == f"kite-agent_{version}-1_all.deb"
    assert _field(deb, "Package") == "kite-agent"
    assert _field(deb, "Version") == f"{version}-1"
    assert _field(deb, "Architecture") == "all"
    depends = _field(deb, "Depends")
    assert "python3 (>= 3.6)" in depends and "python3-requests" in depends


def test_the_package_installs_what_the_rpm_does(deb):
    listing = subprocess.run(["dpkg-deb", "-c", str(deb)], capture_output=True, text=True, check=True).stdout
    entries = {}
    for line in listing.splitlines():
        mode, owner, *_, name = line.split()
        entries[name.rstrip("/")] = (mode, owner)
    assert entries["./opt/kite-agent/agent.py"] == ("-rwxr-xr-x", "root/root")
    assert entries["./opt/kite-agent/enroll.py"] == ("-rwxr-xr-x", "root/root")
    assert entries["./usr/lib/systemd/system/kite-agent.service"] == ("-rw-r--r--", "root/root")
    # the enrolment and the agent's state hold secrets: root only
    assert entries["./etc/kite"] == ("drwx------", "root/root")
    assert entries["./var/lib/kite"] == ("drwx------", "root/root")
    # nothing else of the checkout comes along
    assert not [n for n in entries if "test" in n or "__pycache__" in n or n.endswith(".pyc")]


def test_the_package_carries_this_checkouts_agent(deb, tmp_path):
    subprocess.run(["dpkg-deb", "-x", str(deb), str(tmp_path)], check=True)
    for name in ("agent.py", "enroll.py"):
        assert (tmp_path / "opt/kite-agent" / name).read_bytes() == (HERE / name).read_bytes()
    assert (tmp_path / "usr/lib/systemd/system/kite-agent.service").read_bytes() == \
        (HERE / "kite-agent.service").read_bytes()


def test_the_payload_is_xz_so_older_dpkg_can_read_it(deb):
    # An ar archive: Ubuntu's dpkg-deb would otherwise pick zstd, which
    # Debian 11's dpkg can't unpack.
    assert _ar_members(deb.read_bytes()) == ["debian-binary", "control.tar.xz", "data.tar.xz"]


def _ar_members(body):
    """Member names of an ar archive: 60-byte headers, each body padded to an even length."""
    assert body.startswith(b"!<arch>\n")
    names, pos = [], 8
    while pos < len(body):
        header = body[pos:pos + 60]
        names.append(header[:16].decode().strip().rstrip("/"))
        size = int(header[48:58])
        pos += 60 + size + (size % 2)
    return names


# ---------- the maintainer scripts ----------

def _stubs(tmp_path, enroll_rc=0):
    """A bin dir whose systemctl and python3 log their arguments to calls.log."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    for name, rc in (("systemctl", 0), ("python3", enroll_rc)):
        f = bin_dir / name
        f.write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\nexit {rc}\n')
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
    return bin_dir, log


def _run(tmp_path, script, *args, enroll_rc=0, **env):
    bin_dir, log = _stubs(tmp_path, enroll_rc)
    full_env = {"PATH": f"{bin_dir}:/usr/bin:/bin", **env}
    r = subprocess.run(["sh", str(SCRIPTS / script), *args], env=full_env, capture_output=True, text=True,
                       timeout=30)
    calls = log.read_text().splitlines() if log.exists() else []
    return r, calls


@pytest.mark.parametrize("script", ["postinst", "prerm", "postrm"])
def test_maintainer_scripts_parse_and_are_executable(script):
    path = SCRIPTS / script
    assert os.access(path, os.X_OK)
    assert path.read_text().startswith("#!/bin/sh\n")
    assert subprocess.run(["sh", "-n", str(path)]).returncode == 0


def test_a_fresh_install_without_credentials_prints_the_next_steps(tmp_path):
    r, calls = _run(tmp_path, "postinst", "configure", "")
    assert r.returncode == 0, r.stderr
    assert "Next steps" in r.stdout
    assert calls == ["systemctl daemon-reload"]


def test_a_fresh_install_with_a_token_enrols_and_starts_the_agent(tmp_path):
    r, calls = _run(tmp_path, "postinst", "configure", "",
                    KITE_CONTROLLER="https://controller.example", KITE_TOKEN="tok-123",
                    KITE_CA_FINGERPRINT="ab" * 32, KITE_VMID="101")
    assert r.returncode == 0, r.stderr
    assert calls == [
        "systemctl daemon-reload",
        "python3 /opt/kite-agent/enroll.py --controller https://controller.example --token tok-123 "
        "--vmid 101 --ca-fingerprint " + "ab" * 32,
        "systemctl enable --now kite-agent",
    ]
    assert "enrolled and started" in r.stdout


def test_a_fresh_install_with_the_shared_secret_enrols_by_hostname(tmp_path):
    r, calls = _run(tmp_path, "postinst", "configure",
                    KITE_CONTROLLER="https://controller.example", KITE_SECRET="s3cret",
                    KITE_HOSTNAME="web-01", KITE_TEAM="ops")
    assert r.returncode == 0, r.stderr
    assert calls[1] == ("python3 /opt/kite-agent/enroll.py --controller https://controller.example "
                        "--secret s3cret --hostname web-01 --team ops")


def test_a_failed_enrolment_does_not_fail_the_install(tmp_path):
    r, calls = _run(tmp_path, "postinst", "configure", "", enroll_rc=1,
                    KITE_CONTROLLER="https://controller.example", KITE_TOKEN="expired")
    assert r.returncode == 0, r.stderr
    assert "auto-enroll FAILED" in r.stdout
    assert "systemctl enable --now kite-agent" not in calls


def test_an_upgrade_restarts_a_running_agent_and_never_enrols(tmp_path):
    r, calls = _run(tmp_path, "postinst", "configure", "1.0.0-1",
                    KITE_CONTROLLER="https://controller.example", KITE_TOKEN="tok-123")
    assert r.returncode == 0, r.stderr
    assert calls == ["systemctl daemon-reload", "systemctl try-restart kite-agent"]
    assert "upgraded from 1.0.0-1" in r.stdout


@pytest.mark.parametrize("action", ["abort-upgrade", "abort-remove", "triggered"])
def test_postinst_ignores_the_other_dpkg_actions(tmp_path, action):
    r, calls = _run(tmp_path, "postinst", action, "1.0.0-1")
    assert r.returncode == 0 and calls == []


def test_removal_stops_and_disables_the_agent_but_an_upgrade_does_not(tmp_path):
    r, calls = _run(tmp_path, "prerm", "remove")
    assert r.returncode == 0 and calls == ["systemctl stop kite-agent", "systemctl disable kite-agent"]
    upgrade = tmp_path / "upgrade"
    upgrade.mkdir()
    r, calls = _run(upgrade, "prerm", "upgrade", "1.2.0-1")
    assert r.returncode == 0 and calls == []


@pytest.mark.parametrize("action,reloads", [("remove", True), ("purge", True), ("upgrade", False)])
def test_postrm_reloads_systemd_only_after_the_unit_is_gone(tmp_path, action, reloads):
    r, calls = _run(tmp_path, "postrm", action)
    assert r.returncode == 0
    assert calls == (["systemctl daemon-reload"] if reloads else [])
