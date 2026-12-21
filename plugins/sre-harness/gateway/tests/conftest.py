"""Shared test setup."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _no_cluster(monkeypatch):
    """'/sre status' asks the cluster when KUBECONFIG is set: never a developer's real one in a test."""
    monkeypatch.delenv("KUBECONFIG", raising=False)


@pytest.fixture(autouse=True)
def _no_github_token_file(monkeypatch):
    """'/sre status' reads the minter's token.json when SRE_GITHUB_TOKEN_FILE is set: never a real one here."""
    monkeypatch.delenv("SRE_GITHUB_TOKEN_FILE", raising=False)
