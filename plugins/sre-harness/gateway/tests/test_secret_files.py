"""Credentials that exist only as files in the container are scrubbed like the environment's tokens."""

from __future__ import annotations

from sre_gateway import harness


def test_secret_file_values_are_read_and_scrubbed(tmp_path):
    (tmp_path / "grafana-read-token").write_text("glc_readtokenvalue1234\n", encoding="utf-8")
    (tmp_path / "nagiosgraph-key").write_text("signingkeyvalue5678", encoding="utf-8")
    values = harness.secret_file_values({"SRE_HARNESS_SECRETS_DIR": str(tmp_path)})
    assert values == {
        "file:grafana-read-token": "glc_readtokenvalue1234",
        "file:nagiosgraph-key": "signingkeyvalue5678",
    }
    secrets = harness.outbound_secrets(extra=values)
    text = harness.scrub("token glc_readtokenvalue1234 and key signingkeyvalue5678", secrets)
    assert "glc_readtokenvalue1234" not in text and "signingkeyvalue5678" not in text


def test_links_large_files_and_folders_are_skipped(tmp_path):
    outside = tmp_path / "outside"
    outside.write_text("not-a-secret-file-content", encoding="utf-8")
    folder = tmp_path / "secrets"
    folder.mkdir()
    (folder / "link").symlink_to(outside)
    (folder / "big").write_text("x" * (harness.SECRET_FILE_MAX + 1), encoding="utf-8")
    (folder / "sub").mkdir()
    assert not harness.secret_file_values({"SRE_HARNESS_SECRETS_DIR": str(folder)})


def test_no_secrets_dir_means_nothing_to_add(tmp_path):
    assert not harness.secret_file_values({})
    assert not harness.secret_file_values({"SRE_HARNESS_SECRETS_DIR": str(tmp_path / "missing")})
