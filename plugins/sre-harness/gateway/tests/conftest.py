"""Shared test setup."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _no_cluster(monkeypatch):
    """'/sre status' asks the cluster when KUBECONFIG is set: never a developer's real one in a test."""
    monkeypatch.delenv("KUBECONFIG", raising=False)
