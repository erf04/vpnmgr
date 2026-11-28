"""Tests for Typer CLI commands."""

from __future__ import annotations

from typer.testing import CliRunner

from vpnmgr.cli.main import app
from vpnmgr.core.config import settings
from vpnmgr.core.db import reset_engine

runner = CliRunner()


def test_cli_user_and_status_commands(tmp_path, monkeypatch):
    reset_engine()
    monkeypatch.setattr(settings, "db_path", tmp_path / "cli_test.db")

    res = runner.invoke(app, ["admin", "create", "cliadmin", "--password", "pass1234"])
    assert res.exit_code == 0

    res = runner.invoke(
        app,
        [
            "user",
            "create",
            "charlie",
            "--type",
            "multi",
            "--max-conn",
            "4",
            "--quota",
            "10G",
            "--days",
            "15",
        ],
    )
    assert res.exit_code == 0
    assert "Created user: charlie" in res.stdout

    res = runner.invoke(app, ["user", "list"])
    assert res.exit_code == 0
    assert "charlie" in res.stdout

    res = runner.invoke(app, ["user", "export", "charlie", "--format", "ss"])
    assert res.exit_code == 0
    assert "ss://" in res.stdout

    res = runner.invoke(app, ["status"])
    assert res.exit_code == 0
    assert "Users: 1" in res.stdout
    reset_engine()
