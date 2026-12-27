"""The gateway image and its compose file (homelabia#622, ADR 0036).

The build context is the whole plugin, filtered by gateway/container/Dockerfile.dockerignore. A
runtime file that the ignore list drops is missing from the image, and the build or the first
session fails only after the merge, as the probe image did (0.44.0). These tests read the files
the build reads; they need no docker.

Run: uv run --with pytest --with pyyaml pytest tests/test_gateway_image.py
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
from pathlib import Path

import yaml

PLUGIN = Path(__file__).resolve().parents[1]
CONTAINER = PLUGIN / "gateway" / "container"

# What the gateway needs from the plugin at runtime: Claude Code loads the plugin from here, and
# the agent runs the scripts with `uv run`.
RUNTIME = [
    ".claude-plugin/plugin.json",
    "hooks/hooks.json",
    "scripts/sre_common.py",
    "scripts/srectl_spec.json",
    "schemas/site.schema.json",
    "templates/site-repo/site.yaml",
    "skills/start-incident/SKILL.md",
    "gateway/pyproject.toml",
    "gateway/uv.lock",
    "gateway/README.md",
    "gateway/src/sre_gateway/__main__.py",
    "gateway/src/sre_gateway/heartbeat.py",
    "gateway/container/entrypoint.sh",
    "gateway/container/grafana-mcp.sh",
    "gateway/container/gh-shim.sh",
    "gateway/src/sre_gateway/minter.py",
    "scripts/github_app.py",
]


def ignore_patterns() -> list[str]:
    lines = (CONTAINER / "Dockerfile.dockerignore").read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def ignored(path: str, patterns: list[str]) -> bool:
    """Docker's rule, for the patterns this file uses: a match on the path or on any of its parents."""
    parts = path.split("/")
    prefixes = ["/".join(parts[: i + 1]) for i in range(len(parts))]
    for pattern in patterns:
        if pattern.startswith("!"):
            raise AssertionError("this test does not model exceptions; keep the ignore list a plain denylist")
        bare = pattern.removeprefix("**/")
        for prefix in prefixes:
            if fnmatch.fnmatchcase(prefix, pattern):
                return True
            if pattern.startswith("**/") and fnmatch.fnmatchcase(prefix.rsplit("/", 1)[-1], bare):
                return True
    return False


def copied_sources() -> list[str]:
    text = re.sub(r"\\\n", " ", (CONTAINER / "Dockerfile").read_text(encoding="utf-8"))
    found = []
    for line in text.splitlines():
        words = line.split()
        if not words or words[0] != "COPY" or any(w.startswith("--from") for w in words):
            continue
        found += [w for w in words[1:-1] if not w.startswith("--")]
    return found


def compose() -> dict:
    return yaml.safe_load((CONTAINER / "compose.yaml").read_text(encoding="utf-8"))


def entrypoint() -> str:
    return (CONTAINER / "entrypoint.sh").read_text(encoding="utf-8")


def test_every_runtime_path_exists_and_is_in_the_build_context():
    patterns = ignore_patterns()
    for path in RUNTIME:
        assert (PLUGIN / path).is_file(), path
        assert not ignored(path, patterns), f"{path} is dropped by Dockerfile.dockerignore"


def test_every_harness_script_is_in_the_build_context():
    patterns = ignore_patterns()
    for script in sorted((PLUGIN / "scripts").glob("*.py")):
        assert not ignored(f"scripts/{script.name}", patterns), script.name


def test_tests_and_virtual_environments_stay_out():
    patterns = ignore_patterns()
    for path in ("tests/test_runner.py", "gateway/tests/test_heartbeat.py", "gateway/.venv/bin/python", "probes/x"):
        assert ignored(path, patterns), path


def test_every_copied_source_exists_and_is_sent():
    sources = copied_sources()
    assert "gateway/container/entrypoint.sh" in sources
    for source in sources:
        if source == ".":
            continue
        assert (PLUGIN / source).is_file(), source
        assert not ignored(source, ignore_patterns()), source


def test_every_secret_has_a_reader():
    """A secret nothing reads is a credential handed over for nothing; one read but not mounted fails at start."""
    secrets = set(compose()["secrets"])
    loaded = set(re.findall(r"^load ([a-z0-9-]+) ", entrypoint(), re.MULTILINE))
    loaded |= set(re.findall(r"^\s+\w[\w-]*\) load ([a-z0-9-]+) ", entrypoint(), re.MULTILINE))
    launcher = (CONTAINER / "grafana-mcp.sh").read_text(encoding="utf-8")
    by_file = {name for name in secrets if name in launcher}
    # Read by name from SRE_HARNESS_SECRETS_DIR: the site's slo.token_file and graph_proxy key_file.
    token_files = {"grafana-read-token", "nagiosgraph-key"}
    # Read by kubectl, through the kubeconfig's tokenFile (homelabia#624).
    kubeconfig = (CONTAINER / "kubeconfig.example").read_text(encoding="utf-8")
    by_kubeconfig = {name for name in secrets if f"tokenFile: /run/secrets/{name}\n" in kubeconfig}
    assert by_kubeconfig == {"kube-token"}
    # Read by the token minter only, by path (homelabia#623, ADR 0038).
    by_minter = {"github-app-key"}
    # Read by ssh, through the client configuration's IdentityFile (homelabia#743, ADR 0046).
    ssh_config = (CONTAINER / "ssh_config.example").read_text(encoding="utf-8")
    by_ssh = {name for name in secrets if f"IdentityFile /run/secrets/{name}\n" in ssh_config}
    assert by_ssh == {"ssh-key"}
    assert secrets == loaded | by_file | token_files | by_kubeconfig | by_minter | by_ssh
    assert set(compose()["services"]["gateway"]["secrets"]) == secrets - by_minter
    assert compose()["services"]["token-minter"]["secrets"] == ["github-app-key"]


def test_only_the_selected_agents_model_key_is_read():
    text = entrypoint()
    assert "claude-code) load claude-oauth-token CLAUDE_CODE_OAUTH_TOKEN ;;" in text
    assert "opencode-go) load opencode-api-key OPENCODE_API_KEY ;;" in text
    assert not re.search(r"^load (claude-oauth-token|opencode-api-key)", text, re.MULTILINE)


def loaded_keys(tmp_path: Path, **env: str) -> set[str]:
    """Which model keys the entrypoint's own lines export, run with fake secrets."""
    for name in ("claude-oauth-token", "opencode-api-key"):
        (tmp_path / name).write_text("fake", encoding="utf-8")
    text = entrypoint()
    script = text[: text.index("unset value")] + "\nenv\n"
    base = {"PATH": "/usr/bin:/bin", "SRE_HARNESS_SECRETS_DIR": str(tmp_path)}
    done = subprocess.run(["sh", "-c", script], env={**base, **env}, capture_output=True, text=True, check=True)
    names = {line.split("=", 1)[0] for line in done.stdout.splitlines()}
    return names & {"CLAUDE_CODE_OAUTH_TOKEN", "OPENCODE_API_KEY"}


def test_the_backup_agents_key_is_read_only_with_a_backup(tmp_path):
    """homelabia#668, ADR 0043."""
    agent = {"SRE_GATEWAY_AGENT": "opencode-go"}
    assert loaded_keys(tmp_path, **agent) == {"OPENCODE_API_KEY"}
    assert loaded_keys(tmp_path, **agent, SRE_GATEWAY_BACKUP="") == {"OPENCODE_API_KEY"}
    both = loaded_keys(tmp_path, **agent, SRE_GATEWAY_BACKUP="claude-code/sonnet")
    assert both == {"OPENCODE_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"}


def test_compose_passes_every_model_setting():
    """A setting compose does not name never reaches the gateway, whatever .env says."""
    environment = compose()["services"]["gateway"]["environment"]
    for name in ("AGENT", "MODEL", "MODELS", "FALLBACK_MODELS", "BACKUP", "BACKUP_MODELS"):
        assert f"SRE_GATEWAY_{name}" in environment, name


def test_the_entrypoint_checks_before_it_starts():
    text = entrypoint()
    assert text.index("sre-gateway --check") < text.index('exec sre-gateway "$@"')
    assert "--replace-all credential.https://github.com.helper" in text, "a restart must not fail on git config"


def test_the_gateway_service_is_confined():
    service = compose()["services"]["gateway"]
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in service["security_opt"]
    assert "ports" not in service, "the gateway connects out; it serves nothing"
    assert service.get("network_mode") is None, "bridge network, never the host's (homelabia#622 Q4)"
    assert service["restart"] == "unless-stopped"
    assert service["user"].startswith("${SRE_UID:-950}")


def test_nothing_the_agent_runs_persists_writable():
    """The scripts' environments are code allow-listed commands run: never on a persistent writable mount."""
    service = compose()["services"]["gateway"]
    # The one named volume is the minted token's, a tmpfs (ADR 0038); the uv cache root is a tmpfs mount.
    assert set(compose()["volumes"]) == {"github-token"}
    assert compose()["volumes"]["github-token"]["driver_opts"]["type"] == "tmpfs"
    assert any(str(entry).startswith("/opt/sre-harness/uv-cache:") for entry in service["tmpfs"])
    for volume in service["volumes"]:
        assert "/opt/sre-harness" not in volume.split(":", 2)[1], volume
    dockerfile = (CONTAINER / "Dockerfile").read_text(encoding="utf-8")
    assert "mv /opt/sre-harness/uv-cache /opt/sre-harness/uv-seed" in dockerfile
    assert "archive-v0 | environments-v2) ln -s" in entrypoint()


def test_no_mount_comes_from_a_persons_home():
    for volume in compose()["services"]["gateway"]["volumes"]:
        source = volume.split(":", 1)[0]
        assert not source.startswith(("/home", "~")), volume


def test_healthy_means_the_heartbeat_is_fresh():
    check = compose()["services"]["gateway"]["healthcheck"]
    assert check["test"] == ["CMD", "sre-gateway", "--healthcheck"]


def test_the_image_has_no_pi_and_refuses_it():
    dockerfile = (CONTAINER / "Dockerfile").read_text(encoding="utf-8")
    assert "SRE_GATEWAY_CONTAINER=1" in dockerfile
    assert not re.search(r"\b(npm|node|mise)\b", dockerfile.split("FROM ${PYTHON_IMAGE}", 1)[1])


def test_the_image_pins_what_it_downloads():
    dockerfile = (CONTAINER / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"PYTHON_IMAGE=\S+@sha256:[0-9a-f]{64}", dockerfile)
    assert re.search(r"UV_IMAGE=\S+@sha256:[0-9a-f]{64}", dockerfile)
    for line in re.sub(r"\\\n", " ", dockerfile).splitlines():
        if line.startswith("ADD ") and "https://" in line:
            assert "--checksum=sha256:" in line, line


def test_the_minter_alone_holds_the_app_key_and_the_gateway_reads_its_token_read_only():
    """The agent runs as the gateway's user: it may read an hour-long token, never the key (homelabia#623)."""
    services = compose()["services"]
    minter = services["token-minter"]
    assert minter["user"].startswith("${SRE_MINTER_UID:-951}:"), "its own user, so the key is not the gateway's"
    assert minter["entrypoint"] == ["sre-github-minter"]
    assert minter["read_only"] is True
    assert minter["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in minter["security_opt"]
    assert "ports" not in minter
    assert minter["volumes"] == ["github-token:/run/sre-github"]
    assert "github-token:/run/sre-github:ro" in services["gateway"]["volumes"]
    assert "github-app-key" not in services["gateway"]["secrets"]
    assert compose()["secrets"]["github-app-key"]["file"].startswith("${SRE_MINTER_SECRETS_DIR:?}/")
    # Started, not healthy: GitHub down at boot must not keep the gateway down.
    assert services["gateway"]["depends_on"]["token-minter"]["condition"] == "service_started"
    assert minter["healthcheck"]["test"] == ["CMD", "sre-github-minter", "--healthcheck"]


def test_the_agent_cannot_change_which_hosts_ssh_trusts():
    """The hosts and their pinned keys are read-only mounts outside the writable home (homelabia#743, ADR 0046)."""
    volumes = compose()["services"]["gateway"]["volumes"]
    for name, target in (
        ("ssh_config", "/etc/ssh/ssh_config.d/sre-gateway.conf"),
        ("ssh_known_hosts", "/etc/ssh/ssh_known_hosts"),
    ):
        assert f"${{SRE_GATEWAY_CONFIG_DIR:?}}/{name}:{target}:ro" in volumes
    assert "ssh-key" not in compose()["services"]["token-minter"]["secrets"]
    # ssh reads ~/.ssh/config first, so the writable home must not have one.
    mounts = [entry.split(":", 1) for entry in compose()["services"]["gateway"]["tmpfs"] if ":" in entry]
    assert "ro" in dict(mounts)["/var/lib/sre-harness/gateway/.ssh"].split(",")


def test_the_ssh_example_pins_host_keys_and_never_prompts(tmp_path):
    """What ssh itself makes of the example, for a listed host."""
    config = CONTAINER / "ssh_config.example"
    done = subprocess.run(
        ["ssh", "-F", str(config), "-G", "web01"], capture_output=True, text=True, check=True, cwd=tmp_path
    )
    options = dict(line.split(" ", 1) for line in done.stdout.splitlines() if " " in line)
    assert options["user"] == "sre-ops"
    assert options["hostkeyalias"] == "web01.example"
    assert options["identityfile"] == "/run/secrets/ssh-key"
    assert options["stricthostkeychecking"] in ("true", "yes")
    assert options["userknownhostsfile"] == "/dev/null"
    assert options["batchmode"] == "yes"
    assert options["forwardagent"] == "no"


def test_no_long_lived_github_token_reaches_the_gateway():
    assert "github-token" not in compose()["secrets"]
    assert "GH_TOKEN" not in re.sub(r"^#.*$", "", entrypoint(), flags=re.MULTILINE)
    assert "GH_TOKEN" not in compose()["services"]["gateway"]["environment"]


def test_gh_is_the_shim_and_the_real_binary_is_off_path():
    dockerfile = (CONTAINER / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY --chmod=0755 gateway/container/gh-shim.sh /usr/local/bin/gh" in dockerfile
    assert "/usr/local/libexec/gh" in dockerfile
    assert not re.search(r"install\s[^\n]*/usr/local/bin/gh\b", dockerfile), "the real gh must not shadow the shim"
    assert "openssl" in dockerfile, "the minter signs its JWT with openssl"
    shim = (CONTAINER / "gh-shim.sh").read_text(encoding="utf-8")
    assert 'exec /usr/local/libexec/gh "$@"' in shim
    pyproject = (PLUGIN / "gateway" / "pyproject.toml").read_text(encoding="utf-8")
    assert 'sre-github-minter = "sre_gateway.minter:main"' in pyproject
