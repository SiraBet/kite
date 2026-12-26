"""
agent_releases.seed_agents: the Docker image's built-in agents reach the
directories the controller serves, where newer -- on a fresh install and
after `docker compose up --build`, never over a newer one placed by hand.
"""
import io
import tarfile

from app import agent_releases


def _bundle(path, version):
    data = f'AGENT_VERSION = "{version}"\n'.encode()
    with tarfile.open(path, "w:gz") as tar:
        info = tarfile.TarInfo("agent-linux/agent.py")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))


def _seed(root, version):
    dist, repo = root / "dist", root / "repo"
    dist.mkdir(parents=True)
    (repo / "repodata").mkdir(parents=True)
    _bundle(dist / "kite-agent-linux.tar.gz", version)
    (dist / "kite-agent.exe").write_bytes(b"exe " + version.encode())
    (dist / "kite-agent-setup.exe").write_bytes(b"setup")
    (dist / "kite-agent.exe.version").write_text(version)
    (repo / f"kite-agent-{version}-1.noarch.rpm").write_bytes(b"rpm")
    (repo / "repodata" / "repomd.xml").write_text(f"<repomd>{version}</repomd>")


def test_a_fresh_install_gets_every_agent(tmp_path):
    _seed(tmp_path / "seed", "0.8.0")
    dist, repo = tmp_path / "data" / "dist", tmp_path / "data" / "repo"
    copied = agent_releases.seed_agents(tmp_path / "seed", dist, repo)
    assert len(copied) == 3
    assert agent_releases.bundle_info(dist)["version"] == "0.8.0"
    assert agent_releases.windows_info(dist)["version"] == "0.8.0" and (dist / "kite-agent-setup.exe").exists()
    assert agent_releases.published(repo) == ["0.8.0"] and "0.8.0" in (repo / "repodata" / "repomd.xml").read_text()
    assert agent_releases.seed_agents(tmp_path / "seed", dist, repo) == []        # second start: nothing to do


def test_an_upgrade_replaces_older_agents_but_never_newer_ones(tmp_path):
    _seed(tmp_path / "old", "0.7.0")
    dist, repo = tmp_path / "data" / "dist", tmp_path / "data" / "repo"
    agent_releases.seed_agents(tmp_path / "old", dist, repo)
    _seed(tmp_path / "new", "0.8.0")
    assert len(agent_releases.seed_agents(tmp_path / "new", dist, repo)) == 3
    assert agent_releases.published(repo) == ["0.8.0", "0.7.0"]
    _seed(tmp_path / "older", "0.6.0")
    assert agent_releases.seed_agents(tmp_path / "older", dist, repo) == []
    assert agent_releases.windows_info(dist)["version"] == "0.8.0"


def test_the_deb_reaches_the_apt_repo_where_newer(tmp_path):
    seed, repo = tmp_path / "seed", tmp_path / "data" / "repo"
    (seed / "repo" / "apt").mkdir(parents=True)
    (seed / "repo" / "apt" / "kite-agent_0.8.0-1_all.deb").write_bytes(b"deb 0.8.0")
    copied = agent_releases.seed_agents(seed, tmp_path / "data" / "dist", repo)
    assert copied == ["agent .deb 0.8.0"]
    assert agent_releases.published_debs(repo / "apt") == ["0.8.0"]
    assert agent_releases.seed_agents(seed, tmp_path / "data" / "dist", repo) == []

    # a newer .deb someone placed by hand is never joined by an older image's
    (repo / "apt" / "kite-agent_0.9.0-1_all.deb").write_bytes(b"deb 0.9.0")
    older = tmp_path / "older"
    (older / "repo" / "apt").mkdir(parents=True)
    (older / "repo" / "apt" / "kite-agent_0.8.5-1_all.deb").write_bytes(b"deb 0.8.5")
    assert agent_releases.seed_agents(older, tmp_path / "data" / "dist", repo) == []
    assert agent_releases.published_debs(repo / "apt") == ["0.9.0", "0.8.0"]


def test_deb_versions_are_read_from_the_file_names(tmp_path):
    for name in ("kite-agent_1.2.0-1_all.deb", "kite-agent_1.10.0-2_all.deb", "kite-agent_1.3.0-1_amd64.deb",
                 "other_9.9.9-1_all.deb", "Packages"):
        (tmp_path / name).write_bytes(b"")
    assert agent_releases.published_debs(tmp_path) == ["1.10.0", "1.2.0"]
