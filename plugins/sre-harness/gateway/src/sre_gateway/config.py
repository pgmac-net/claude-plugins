"""Gateway configuration: the site's chat section, plus tokens from the environment."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sre_gateway import harness
from sre_gateway.attachments import Limits

# Environment variables the gateway reads for itself. Tokens are named by the site.
MCP_CONFIG_ENV = "SRE_GATEWAY_MCP_CONFIG"
MODEL_ENV = "SRE_GATEWAY_MODEL"
# The models a conversation may switch to, and the order failover tries them in (homelabia#657, ADR 0041).
MODELS_ENV = "SRE_GATEWAY_MODELS"
FALLBACK_ENV = "SRE_GATEWAY_FALLBACK_MODELS"
STATE_ENV = "SRE_GATEWAY_STATE"
AGENT_ENV = "SRE_GATEWAY_AGENT"
PI_ENV = "SRE_GATEWAY_PI"
PI_HOME_ENV = "SRE_GATEWAY_PI_HOME"
NAGIOS_MCP_ENV = "SRE_GATEWAY_NAGIOS_MCP"
# The agent a conversation may be moved to when this one fails, as 'claude-code/<model>' (homelabia#668).
BACKUP_ENV = "SRE_GATEWAY_BACKUP"
BACKUP_MODELS_ENV = "SRE_GATEWAY_BACKUP_MODELS"
BACKUP_AGENT = "claude-code"
CLAUDE_TOKEN_ENV = "CLAUDE_CODE_OAUTH_TOKEN"  # noqa: S105 - the variable's name
OPENCODE_KEY_ENV = "OPENCODE_API_KEY"
OPENCODE_BASE_URL_ENV = "SRE_GATEWAY_OPENCODE_BASE_URL"
OPENCODE_TIMEOUT_ENV = "SRE_GATEWAY_OPENCODE_TIMEOUT"
OPENCODE_DEFAULT_BASE_URL = "https://opencode.ai/inference/go/openai/v1"
OPENCODE_DEFAULT_TIMEOUT = 180.0
AGENTS = ("claude-code", "pi", "opencode-go")
# Set by the gateway image (ADR 0036). The image carries no Pi, so the container refuses it at --check.
CONTAINER_ENV = "SRE_GATEWAY_CONTAINER"
CONTAINER_AGENTS = ("claude-code", "opencode-go")


def opencode_model_id(model: str | None) -> str | None:
    """The bare OpenCode Go model id, accepting '<id>' or 'opencode-go/<id>'."""
    if not model or not model.strip():
        return None
    provider, sep, name = model.strip().partition("/")
    if not sep:
        return provider
    if provider != "opencode-go" or not name.strip():
        return None
    return name.strip()


def model_list(value: str | None) -> tuple[str, ...]:
    """A comma- or space-separated list of model names, in order, without repeats."""
    names = (part.strip() for part in (value or "").replace(",", " ").split())
    return tuple(dict.fromkeys(name for name in names if name))


class ConfigError(Exception):
    """The gateway cannot start with this configuration."""


@dataclass
class Config:  # pylint: disable=too-many-instance-attributes
    site_root: Path
    doc: dict[str, Any]
    chat: dict[str, Any]
    tokens: dict[str, str] = field(repr=False)
    runner_auth: tuple[str, str] | None = field(default=None, repr=False)
    mcp_config: Path | None = None
    model: str | None = None
    models: tuple[str, ...] = ()
    fallback_models: tuple[str, ...] = ()
    state_dir: Path = field(default_factory=lambda: harness.sre_common.state_dir() / "gateway")
    agent: str = "claude-code"
    pi: str = "pi"
    pi_home: Path = field(default_factory=lambda: Path.home() / ".config" / "sre-harness" / "pi")
    nagios_mcp: str = "nagios-mcp"
    opencode_api_key: str = field(default="", repr=False)
    opencode_base_url: str = OPENCODE_DEFAULT_BASE_URL
    opencode_timeout: float = OPENCODE_DEFAULT_TIMEOUT
    # The backup agent's model, None for no backup; the models it may run; its token, read only with a backup.
    backup_model: str | None = None
    backup_models: tuple[str, ...] = ()
    claude_token: str = field(default="", repr=False)

    def nagios_base_url(self) -> str | None:
        """Nagios's base URL, from the runner's status URL: 'http://h/cgi-bin/statusjson.cgi' -> 'http://h/'."""
        head, sep, _ = str(self.runner.get("status_url") or "").partition("cgi-bin/")
        return head if sep else None

    def mcp_servers(self) -> dict[str, dict[str, Any]]:
        """The servers in the gateway's MCP configuration file; empty when there is none."""
        if not self.mcp_config:
            return {}
        try:
            doc = json.loads(self.mcp_config.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"{MCP_CONFIG_ENV} could not be read as JSON: {exc.__class__.__name__}") from exc
        servers = doc.get("mcpServers") if isinstance(doc, dict) else None
        return servers if isinstance(servers, dict) else {}

    @property
    def responders(self) -> frozenset[str]:
        return frozenset(self.chat["responders"])

    @property
    def approvers(self) -> frozenset[str]:
        return frozenset(self.chat["approvers"])

    @property
    def hub(self) -> str:
        return self.chat["hub_channel"]

    @property
    def approval_ttl(self) -> int:
        return int(self.chat.get("approval_ttl_seconds", 300))

    @property
    def idle_stop_seconds(self) -> int:
        return int(self.chat.get("idle_stop_minutes", 30)) * 60

    @property
    def question_idle_seconds(self) -> int:
        return int(self.chat.get("question_idle_minutes", 5)) * 60

    @property
    def max_sessions(self) -> int:
        return int(self.chat.get("max_sessions", 2))

    @property
    def link_hosts(self) -> frozenset[str]:
        """Hosts whose links stay clickable in chat (chat.link_hosts). Empty: no link is clickable."""
        return frozenset(str(host).lower() for host in self.chat.get("link_hosts") or [])

    @property
    def attachments(self) -> Limits:
        """How much of a message's text attachments is read (chat.attachments, with defaults)."""
        return Limits.from_site(self.chat.get("attachments"))

    @property
    def evidence_dir(self) -> Path | None:
        """incident.evidence_dir, expanded: where copies of shared images go, one directory per incident."""
        evidence = (self.doc.get("incident") or {}).get("evidence_dir")
        return Path(evidence).expanduser() if evidence else None

    @property
    def runner(self) -> dict[str, Any]:
        """The site's runner section; empty when it has none."""
        return self.doc.get("runner") or {}

    def credential_names(self) -> list[str]:
        """Environment variables the site says hold credentials."""
        return harness.sre_common.credential_names(self.doc)

    def private_repos(self) -> str:
        """The site's private repositories, as the harness scripts' PRIVATE_ENV lists them."""
        repos = self.doc.get("repos", {}).values()
        return ",".join(sorted({repo["repo"] for repo in repos if repo.get("visibility") == "private"}))

    def readable_dirs(self) -> list[Path]:
        """Directories the agent may read besides the site: the plugin and the site's local repository checkouts."""
        dirs = [harness.PLUGIN_ROOT]
        for alias, repo in self.doc.get("repos", {}).items():
            local = repo.get("path")
            if alias != "catalog" and local and Path(local).expanduser().is_dir():
                dirs.append(Path(local).expanduser().resolve())
        evidence = self.doc.get("incident", {}).get("evidence_dir")
        if evidence:
            dirs.append(Path(evidence).expanduser())
        return dirs


def _runner_auth(doc: dict[str, Any], env: dict[str, str], take_tokens: bool) -> tuple[str, str] | None:
    """The alert source's login, if the site has a runner; removed from this environment once read."""
    runner = doc.get("runner") or {}
    if not runner:
        return None
    try:
        auth = harness.alerts.credentials(doc, env)
    except harness.sre_common.SiteError as exc:
        raise ConfigError(str(exc)) from exc
    if take_tokens:
        # The agent reads monitoring through its own read-only tools, never with the runner's login.
        for name in (runner.get("user_env"), runner.get("password_env")):
            if name:
                os.environ.pop(name, None)
    return auth


def _load_backup(config: Config, env: dict[str, str], take_tokens: bool) -> None:
    """The backup agent's settings (ADR 0043). A missing token is no error here: the gateway runs without a backup."""
    named = (env.get(BACKUP_ENV) or "").strip()
    if not named:
        return
    agent, _, model = named.partition("/")
    if agent != BACKUP_AGENT or not model or any(ch.isspace() for ch in model):
        raise ConfigError(f"{BACKUP_ENV} must be {BACKUP_AGENT}/<model>")
    if config.agent != "opencode-go":
        raise ConfigError(f"{BACKUP_ENV} needs {AGENT_ENV}=opencode-go; no other agent can have a backup")
    config.backup_model = model
    config.backup_models = model_list(env.get(BACKUP_MODELS_ENV))
    config.claude_token = env.get(CLAUDE_TOKEN_ENV, "").strip()
    if take_tokens:
        # Out of this environment, so the main agent's commands and MCP servers never inherit it.
        os.environ.pop(CLAUDE_TOKEN_ENV, None)


def load(env: dict[str, str] | None = None, take_tokens: bool = True) -> Config:  # noqa: PLR0912, PLR0914  # pylint: disable=too-many-locals,too-many-branches
    """Resolve and validate the site, read the chat section and the tokens.

    With take_tokens, the tokens are removed from this process's environment
    once read, so the agent the gateway starts never inherits them.
    """
    env = dict(os.environ) if env is None else env
    try:
        site_root = harness.sre_common.resolve_site(env=env)
        report = harness.validate_site.validate(site_root)
    except harness.sre_common.SiteError as exc:
        raise ConfigError(str(exc)) from exc
    if not report.ok:
        # The validator's messages name keys and rules, never values, so they are safe to show.
        shown = "; ".join(report.errors[:3])
        more = f" (and {len(report.errors) - 3} more)" if len(report.errors) > 3 else ""
        raise ConfigError(f"site is not valid: {shown}{more}")
    doc = harness.sre_common.load_yaml(site_root / harness.sre_common.SITE_FILE)
    chat = doc.get("chat") or {}
    if not chat:
        raise ConfigError("site.yaml has no chat section; the gateway has nothing to connect to")

    tokens = {}
    for role, name in chat["secrets_env"].items():
        value = env.get(name, "")
        if not value:
            raise ConfigError(f"environment variable {name} ({role}) is not set")
        tokens[role] = value
        if take_tokens:
            os.environ.pop(name, None)

    mcp = env.get(MCP_CONFIG_ENV)
    if mcp and not Path(mcp).expanduser().is_file():
        raise ConfigError(f"{MCP_CONFIG_ENV} names a file that does not exist")
    agent = env.get(AGENT_ENV) or "claude-code"
    if agent not in AGENTS:
        raise ConfigError(f"{AGENT_ENV} must be one of {', '.join(AGENTS)}")
    if env.get(CONTAINER_ENV) == "1" and agent not in CONTAINER_AGENTS:
        raise ConfigError(
            f"{AGENT_ENV}={agent} is not supported in the container image; use one of {', '.join(CONTAINER_AGENTS)}"
        )
    config = Config(
        site_root=site_root,
        doc=doc,
        chat=chat,
        tokens=tokens,
        runner_auth=_runner_auth(doc, env, take_tokens),
        mcp_config=Path(mcp).expanduser() if mcp else None,
        model=env.get(MODEL_ENV) or None,
        models=model_list(env.get(MODELS_ENV)),
        fallback_models=model_list(env.get(FALLBACK_ENV)),
        agent=agent,
    )
    if env.get(STATE_ENV):
        config.state_dir = Path(env[STATE_ENV]).expanduser()
    config.pi = env.get(PI_ENV) or config.pi
    config.nagios_mcp = env.get(NAGIOS_MCP_ENV) or config.nagios_mcp
    if env.get(PI_HOME_ENV):
        config.pi_home = Path(env[PI_HOME_ENV]).expanduser()
    if agent == "opencode-go":
        config.opencode_api_key = env.get(OPENCODE_KEY_ENV, "")
        if take_tokens and config.opencode_api_key:
            os.environ.pop(OPENCODE_KEY_ENV, None)
        config.opencode_base_url = env.get(OPENCODE_BASE_URL_ENV) or config.opencode_base_url
        if env.get(OPENCODE_TIMEOUT_ENV):
            try:
                config.opencode_timeout = float(env[OPENCODE_TIMEOUT_ENV])
            except ValueError as exc:
                raise ConfigError(f"{OPENCODE_TIMEOUT_ENV} must be a number of seconds") from exc
    _load_backup(config, env, take_tokens)
    return config
