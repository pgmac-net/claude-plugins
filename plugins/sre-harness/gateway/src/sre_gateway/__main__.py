"""Run the gateway: `sre-gateway` (connect and serve) or `sre-gateway --check` (validate and exit)."""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import dataclasses
import logging
import os
import shutil
import signal
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sre_gateway import (
    busy,
    charts_view,
    cluster,
    direct_tools,
    harness,
    heartbeat,
    models,
    opencode,
    pi,
    prompts,
    timeline_image,
)
from sre_gateway.agent import AskPermission, SdkDriver
from sre_gateway.agent_backup import Backup, backup_models
from sre_gateway.approvals import Decision
from sre_gateway.auto_approve import ReadOnlyRules
from sre_gateway.config import (
    BACKUP_AGENT,
    CLAUDE_TOKEN_ENV,
    MODEL_ENV,
    OPENCODE_BASE_URL_ENV,
    OPENCODE_KEY_ENV,
    OPENCODE_TIMEOUT_ENV,
    PI_ENV,
    STATE_ENV,
    Config,
    ConfigError,
    load,
    opencode_model_id,
)
from sre_gateway.gateway import Gateway, Settings
from sre_gateway.models import ModelChoice
from sre_gateway.runner import NagiosFeed, Runner, RunnerSettings, RunnerState
from sre_gateway.security import CodeHostFeed, SecurityDesk, SecurityState
from sre_gateway.tracker import GhTracker

log = logging.getLogger("sre_gateway")


def _session_flags(*, triage: str | None, question: bool, security: str | None, private: bool) -> tuple[bool, bool]:
    """(joined, read_only) for a session's policy flags, shared by both agent drivers."""
    joined = private and not triage
    read_only = question or (bool(security) and not triage and not joined)
    return joined, read_only


def agent_options(  # noqa: PLR0913  pylint: disable=too-many-arguments
    config: Config,
    resume: str | None,
    can_use_tool: Any,
    *,
    triage: str | None = None,
    question: bool = False,
    security: str | None = None,
    private: bool = False,
    model: str | None = None,
) -> Any:
    """How every agent session runs: the site as working directory, the plugin loaded, only the chat policy.

    A triage-only session gets the narrower triage rules and instructions; the
    gateway starts it again with the chat ones once a responder speaks. A
    question gets the question rules and instructions, for life. A security
    triage gets its own, urgent when it is also a triage (ADR 0029). Once a
    responder has joined it, it gets the chat rules and may ask to update the
    comments of its batch.
    """
    from claude_agent_sdk import ClaudeAgentOptions  # noqa: PLC0415  pylint: disable=import-outside-toplevel

    joined, read_only = _session_flags(triage=triage, question=question, security=security, private=private)
    options: dict[str, Any] = {
        "cwd": str(config.site_root),
        "add_dirs": [str(path) for path in config.readable_dirs()],
        "plugins": [{"type": "local", "path": str(harness.PLUGIN_ROOT)}],
        # No user, project or local settings: nothing on this machine can widen the policy.
        "setting_sources": [],
        "settings": harness.chat_policy.settings_json(
            config.chat, triage=bool(triage), question=question, security=bool(security), joined=joined
        ),
        "permission_mode": "default",
        "can_use_tool": can_use_tool,
        "system_prompt": {
            "type": "preset",
            "preset": "claude_code",
            "append": prompts.system_append(
                str(harness.SCRIPTS),
                triage=bool(triage),
                question=question,
                security=bool(security),
                joined=joined,
                readable=", ".join(str(path) for path in (config.site_root, *config.readable_dirs())),
            ),
        },
        # A triage-only session carries its token: the harness scripts let it write only to the record it opened.
        "env": {
            # A backup agent's own token: it is not in the gateway's environment (ADR 0043).
            **({CLAUDE_TOKEN_ENV: config.claude_token} if config.claude_token else {}),
            "SRE_HARNESS_SITE": str(config.site_root),
            # One current-incident pointer serves every session: chat sessions must name their incident.
            harness.sre_common.NO_CURRENT_ENV: "1",
            **({harness.sre_common.TRIAGE_ENV: triage} if triage else {}),
            # A security triage's token names the batch of issues its submit, then its update, may comment on.
            **({harness.sre_common.SECURITY_ENV: security} if security else {}),
            # A security triage's conversation, even after a responder joins, writes to private repositories only.
            **({harness.sre_common.PRIVATE_ENV: config.private_repos()} if private or security else {}),
            **({harness.sre_common.READONLY_ENV: "1"} if read_only else {}),
        },
        "resume": resume,
        "stderr": lambda line: log.debug("agent: %s", line),
    }
    if config.mcp_config:
        options["mcp_servers"] = str(config.mcp_config)
    if model or config.model:
        options["model"] = model or config.model
    return ClaudeAgentOptions(**options)


def read_only_rules(chat: dict[str, Any], site_root: Path) -> ReadOnlyRules | None:
    """What the read-only judge needs (ADR 0040), or None when the site sets chat.auto_approve_reads: false."""
    if chat.get("auto_approve_reads", True) is False:
        return None
    policies = _policies(chat)
    sessions = {kind: policies[kind] for kind in ("chat", "triage", "question")}
    return ReadOnlyRules(policy=policies["chat"], cwd=site_root, sessions=sessions)


def _policies(chat: dict[str, Any]) -> dict[str, Any]:
    rules = {
        "chat": harness.chat_policy.rules(chat),
        "triage": harness.chat_policy.triage_rules(chat),
        "question": harness.chat_policy.question_rules(chat),
        "security": harness.chat_policy.security_rules(chat, urgent=False),
        "security-urgent": harness.chat_policy.security_rules(chat, urgent=True),
        "joined": harness.chat_policy.joined_rules(chat),
    }
    return {name: harness.tool_policy.Policy.from_rules(value) for name, value in rules.items()}


def _policy_mode(triage: str | None, question: bool, security: str | None, joined: bool) -> str:
    if joined:
        return "joined"
    if security:
        return "security-urgent" if triage else "security"
    if question:
        return "question"
    if triage:
        return "triage"
    return "chat"


def pi_problems(config: Config) -> list[str]:
    """Why the gateway cannot run Pi with this configuration; empty when it can."""
    problems = []
    if not config.model or "/" not in config.model:
        problems.append(f"{MODEL_ENV} must name the Pi model as provider/id")
    if not pi.find_pi(config.pi):
        problems.append(f"no Pi binary '{config.pi}' ({PI_ENV})")
    if config.runner and not config.runner_auth:
        problems.append("the runner has no read-only Nagios login for the agent's Nagios tools")
    return problems


def opencode_go_problems(config: Config) -> list[str]:
    """Why the gateway cannot run the direct OpenCode Go agent; empty when it can."""
    problems = []
    if opencode_model_id(config.model) is None:
        problems.append(f"{MODEL_ENV} must name a model id or opencode-go/<id> for the opencode-go agent")
    if not config.opencode_api_key:
        problems.append(f"environment variable {OPENCODE_KEY_ENV} is not set")
    if not config.opencode_base_url.startswith(("http://", "https://")):
        problems.append(f"{OPENCODE_BASE_URL_ENV} must be an http(s) URL")
    if config.opencode_timeout <= 0:
        problems.append(f"{OPENCODE_TIMEOUT_ENV} must be positive")
    if config.runner and not config.runner_auth:
        problems.append("the runner has no read-only Nagios login for the agent's Nagios tools")
    return problems


def pi_driver_factory(config: Config) -> Callable[..., pi.PiDriver]:
    """Set up the gateway-owned Pi home, and return a factory for Pi sessions under the chat policy."""
    nagios = None
    base = config.nagios_base_url()
    if config.runner_auth and base:
        user, password = config.runner_auth
        nagios = {"nagios_url": base, "nagios_user": user, "nagios_pass": password}
    for warning in pi.prepare_home(config.pi_home, config.mcp_servers(), nagios, shutil.which(config.nagios_mcp)):
        log.warning("%s", warning)
    setup = pi.PiSetup(
        pi=pi.find_pi(config.pi) or config.pi,
        model=config.model or "",
        home=config.pi_home,
        session_dir=config.state_dir / "pi-sessions",
        cwd=config.site_root,
        env={"SRE_HARNESS_SITE": str(config.site_root), harness.sre_common.NO_CURRENT_ENV: "1"},
    )
    policies = _policies(config.chat)
    private_repos = config.private_repos()
    readable = ", ".join(str(path) for path in (config.site_root, *config.readable_dirs()))

    def make(  # noqa: PLR0913, PLR0917  # pylint: disable=too-many-arguments,too-many-positional-arguments
        ask: AskPermission,
        triage: str | None,
        question: bool = False,
        security: str | None = None,
        private: bool = False,
        model: str | None = None,
    ) -> pi.PiDriver:
        joined, read_only = _session_flags(triage=triage, question=question, security=security, private=private)
        mode = _policy_mode(triage, question, security, joined)
        return pi.PiDriver(
            dataclasses.replace(setup, model=model) if model else setup,
            policies[mode],
            ask,
            system_append=prompts.system_append(
                str(harness.SCRIPTS),
                triage=bool(triage),
                question=question,
                security=bool(security),
                joined=joined,
                readable=readable,
            ),
            triage_token=None if question else triage,
            read_only=read_only,
            security_token=security or None,
            private_repos=private_repos if private or security else None,
        )

    return make


def opencode_go_driver_factory(config: Config) -> Callable[..., opencode.OpenCodeDriver]:
    """Set up the direct OpenCode Go agent and return a factory for its sessions."""
    nagios = None
    base = config.nagios_base_url()
    if config.runner_auth and base:
        user, password = config.runner_auth
        nagios = {"nagios_url": base, "nagios_user": user, "nagios_pass": password}
    servers, warnings = direct_tools.prepare_mcp_servers(
        config.mcp_servers(), nagios, shutil.which(config.nagios_mcp), config.state_dir / "opencode-go"
    )
    for warning in warnings:
        log.warning("%s", warning)
    setup = opencode.OpenCodeSetup(
        api_key=config.opencode_api_key,
        base_url=config.opencode_base_url,
        model=opencode_model_id(config.model) or "",
        cwd=config.site_root,
        session_dir=config.state_dir / "opencode-go-sessions",
        timeout=config.opencode_timeout,
        env={"SRE_HARNESS_SITE": str(config.site_root), harness.sre_common.NO_CURRENT_ENV: "1"},
        mcp_servers=servers,
    )
    policies = _policies(config.chat)
    private_repos = config.private_repos()
    readable = ", ".join(str(path) for path in (config.site_root, *config.readable_dirs()))

    def make(  # noqa: PLR0913, PLR0917  # pylint: disable=too-many-arguments,too-many-positional-arguments
        ask: AskPermission,
        triage: str | None,
        question: bool = False,
        security: str | None = None,
        private: bool = False,
        model: str | None = None,
    ) -> opencode.OpenCodeDriver:
        joined, read_only = _session_flags(triage=triage, question=question, security=security, private=private)
        mode = _policy_mode(triage, question, security, joined)
        chosen = opencode_model_id(model) if model else None
        return opencode.OpenCodeDriver(
            dataclasses.replace(setup, model=chosen) if chosen else setup,
            policies[mode],
            ask,
            system_append=prompts.system_append(
                str(harness.SCRIPTS),
                triage=bool(triage),
                question=question,
                security=bool(security),
                joined=joined,
                readable=readable,
            ),
            triage_token=None if question else triage,
            read_only=read_only,
            security_token=security or None,
            private_repos=private_repos if private or security else None,
        )

    return make


def claude_driver_factory(config: Config) -> Callable[..., SdkDriver]:
    """A factory for Claude Code sessions."""

    def make(  # noqa: PLR0913, PLR0917  # pylint: disable=too-many-arguments,too-many-positional-arguments
        ask: AskPermission,
        triage: str | None,
        question: bool = False,
        security: str | None = None,
        private: bool = False,
        model: str | None = None,
    ) -> SdkDriver:
        return SdkDriver(
            lambda resume, can_use: agent_options(
                config,
                resume,
                can_use,
                triage=triage,
                question=question,
                security=security,
                private=private,
                model=model,
            ),
            ask,
        )

    return make


def build_backup(config: Config) -> Backup | None:
    """The agent a conversation can be moved to, if one is configured (homelabia#668, ADR 0043)."""
    if not config.backup_model:
        return None
    claude = dataclasses.replace(config, agent=BACKUP_AGENT, model=config.backup_model)
    return Backup(
        BACKUP_AGENT,
        backup_models(BACKUP_AGENT, config.backup_model, config.backup_models),
        claude_driver_factory(claude),
        None if config.claude_token else f"no Claude credential ({CLAUDE_TOKEN_ENV})",
    )


def record(decision: Decision) -> None:
    """Write an approver's decision to the incident's audit log."""
    harness.audit.record_chat_decision(
        decision.incident,
        harness.audit.ChatDecision(
            outcome=decision.outcome,
            tool=decision.tool,
            tool_input=decision.tool_input,
            tool_use_id=decision.tool_use_id,
            approver=decision.approver,
            link=decision.link,
            reason=decision.reason,
        ),
    )


def build_runner(config: Config) -> Runner | None:
    """The alert source, when the site configures one (enabled or not: a drill needs it either way)."""
    if not config.runner:
        return None
    settings = RunnerSettings.from_site(config.doc)
    feed = NagiosFeed(config.site_root, config.doc, config.runner_auth)
    return Runner(settings, feed, RunnerState.load(config.state_dir / "runner.json"))


def build_security(config: Config) -> SecurityDesk | None:
    """The finding-issue source, when the site configures one (enabled or not: a drill needs it either way)."""
    if not config.doc.get("security_triage"):
        return None
    settings = harness.security_triage.settings(config.doc)
    return SecurityDesk(
        settings,
        CodeHostFeed(settings),
        SecurityState.load(config.state_dir / "security.json"),
        timezone=config.doc["incident"]["timezone"],
        log_dir=config.state_dir / "security",
    )


def model_choice(config: Config) -> ModelChoice:
    """The models this gateway's conversations may run on (homelabia#657, ADR 0041)."""
    limits_reader = None
    if config.agent == "opencode-go":
        lister = models.opencode_lister(config.opencode_base_url, config.opencode_api_key)
        limits_reader = models.opencode_limits_reader(config.opencode_base_url, config.opencode_api_key)
    elif config.agent == "pi":
        lister = models.pi_lister(config.pi, {**os.environ, "PI_CODING_AGENT_DIR": str(config.pi_home)})
    else:
        lister = models.claude_lister()
    return ModelChoice(
        config.agent, config.model, config.models, config.fallback_models, lister, limits_reader=limits_reader
    )


def build(config: Config) -> Gateway:
    from sre_gateway.slack import SlackAdapter  # noqa: PLC0415  pylint: disable=import-outside-toplevel

    extra = {**harness.secret_file_values(dict(os.environ)), **config.tokens}
    if config.runner_auth:
        extra["runner_password"] = config.runner_auth[1]
    if config.claude_token:
        extra["claude_token"] = config.claude_token
    secrets = harness.outbound_secrets(extra=extra, names=config.credential_names())

    if config.agent == "pi":
        driver_factory = pi_driver_factory(config)
    elif config.agent == "opencode-go":
        driver_factory = opencode_go_driver_factory(config)
    else:
        driver_factory = claude_driver_factory(config)

    settings = Settings(
        hub=config.hub,
        responders=config.responders,
        approvers=config.approvers,
        approval_ttl=config.approval_ttl,
        idle_seconds=config.idle_stop_seconds,
        max_sessions=config.max_sessions,
        state_dir=config.state_dir,
        agent=config.agent,
        question_idle_seconds=config.question_idle_seconds,
        attachments=config.attachments,
        evidence_dir=config.evidence_dir,
        timezone=config.doc["incident"]["timezone"],
        timeline=timeline_image.enabled(dict(os.environ)),
        charts=charts_view.enabled(dict(os.environ)),
        tracker_responders=tuple(config.doc["incident"].get("responders") or ()),
        read_only=read_only_rules(config.chat, config.site_root),
    )
    return Gateway(
        settings,
        chat=SlackAdapter(
            config.tokens["bot_token"],
            config.tokens["app_token"],
            config.link_hosts,
            heartbeat_file=config.state_dir / heartbeat.FILE,
        ),
        tracker=GhTracker(config.doc),
        driver_factory=driver_factory,
        record=record,
        scrub=lambda text: harness.scrub(text, secrets),
        runner=build_runner(config),
        security=build_security(config),
        record_policy=harness.audit.record_policy_change,
        env_values=secrets,
        audit_closed=harness.audit_hook.is_closed,
        models=model_choice(config),
        record_model=harness.gateway_audit.record_model_change,
        backup=build_backup(config),
        record_stop=harness.gateway_audit.record_stop,
    )


async def serve(config: Config) -> None:
    gateway = build(config)
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, lambda: asyncio.ensure_future(gateway.chat.stop()))
    await gateway.run()


PR_SET_DUMPABLE = 4


def not_dumpable() -> bool:
    """Make this process non-dumpable, so the agent cannot read its tokens from /proc (ADR 0036).

    The agent runs as the gateway's user. Removing a token from os.environ does not change the
    environment the process started with, which /proc/<pid>/environ still shows to the same user.
    A non-dumpable process's /proc entries belong to root. Its children are dumpable again once
    they exec, so the agent's own processes are unaffected. Linux only; elsewhere a no-op.
    """
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False


def state_path(env: dict[str, str]) -> Path:
    """The gateway's state directory, where the heartbeat and the busy file are."""
    return Path(env[STATE_ENV]).expanduser() if env.get(STATE_ENV) else harness.sre_common.state_dir(env) / "gateway"


def healthcheck(env: dict[str, str]) -> int:
    """The container healthcheck: the heartbeat in the gateway's state directory is fresh (ADR 0036)."""
    ok, line = heartbeat.healthy(state_path(env) / heartbeat.FILE, time.time())
    print(line)
    return 0 if ok else 1


def busy_check(env: dict[str, str]) -> int:
    """For a deploy: 0 if nothing is in flight, 3 if a turn, an approval or a question is, 4 if it cannot tell."""
    code, line = busy.check(state_path(env), time.time())
    print(line)
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Chat-ops gateway for the sre-harness plugin.")
    parser.add_argument("--check", action="store_true", help="validate the site and environment, then exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="log debug output, including the agent's stderr")
    parser.add_argument(
        "--healthcheck",
        action="store_true",
        help="exit 0 if the chat connection beat in the last 120 s, else 1; reads no site and no tokens",
    )
    parser.add_argument(
        "--busy",
        action="store_true",
        help="exit 0 if nothing is in flight, 3 if a turn, approval or question is, 4 if it cannot tell (ADR 0039)",
    )
    args = parser.parse_args(argv)
    if args.healthcheck:
        return healthcheck(dict(os.environ))
    if args.busy:
        return busy_check(dict(os.environ))
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    if not not_dumpable() and sys.platform.startswith("linux"):
        log.warning("could not mark the gateway non-dumpable: the agent may read its start environment")
    try:
        config = load()
        harness.chat_policy.rules(config.chat)
        if config.agent == "pi":
            problems = pi_problems(config)
        elif config.agent == "opencode-go":
            problems = opencode_go_problems(config)
        else:
            problems = []
        problems += model_choice(config).problems()
        if problems:
            raise ConfigError("; ".join(problems))
    except (ConfigError, ValueError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    if args.check:
        runner = config.runner
        state = "none" if not runner else f"{'enabled' if runner['enabled'] else 'disabled'}, source {runner['source']}"
        section = config.doc.get("security_triage") or {}
        security = "none" if not section else "enabled" if section["enabled"] else "disabled"
        model = config.model or "default"
        detail = ""
        if config.agent == "opencode-go":
            model = f"opencode-go/{opencode_model_id(config.model) or config.model}"
            detail = ", direct OpenCode Go"
        kube = "configured" if cluster.configured() else "not configured"
        choice = model_choice(config)
        allowed = ", ".join(choice.allowed) if choice.allowed else "the provider's list"
        detail += f"; models allowed: {allowed}; failover: {', '.join(choice.fallbacks) or 'off'}"
        if config.backup_model:
            detail += f"; backup agent: {build_backup(config).state()}"
        print(
            f"ok: site {config.doc['site']['name']}, {len(config.responders)} responder(s), "
            f"{len(config.approvers)} approver(s), runner {state}, security triage {security}, "
            f"cluster {kube}, agent {config.agent} "
            f"(model {model}){detail}, plugin {harness.PLUGIN_ROOT}"
        )
        return 0
    asyncio.run(serve(config))
    return 0


if __name__ == "__main__":
    sys.exit(main())
