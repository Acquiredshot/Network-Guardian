# Copyright (c) 2026 Wolf-Pak Innovations LLC. All Rights Reserved.
"""ng-probe / ng-sentinel operator credential handling (no password in argv)."""

from __future__ import annotations

import argparse
import io
import os
import stat
import sys

import pytest

from network_guardian.agent.probe import add_credential_args, resolve_credentials


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("NG_PROBE_PASSWORD", raising=False)
    monkeypatch.delenv("NG_PROBE_USERNAME", raising=False)


def _parse(*argv: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    add_credential_args(parser)
    return parser.parse_args(list(argv))


def test_no_sources_means_interactive_prompt():
    assert resolve_credentials(_parse()) == (None, None)


def test_env_password_and_username(monkeypatch):
    monkeypatch.setenv("NG_PROBE_PASSWORD", "env-pw")
    monkeypatch.setenv("NG_PROBE_USERNAME", "alice")
    assert resolve_credentials(_parse()) == ("alice", "env-pw")


def test_username_flag_used_when_no_env():
    assert resolve_credentials(_parse("-u", "bob")) == ("bob", None)


def test_password_stdin(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("stdin-pw\nsecond line\n"))
    assert resolve_credentials(_parse("--password-stdin"))[1] == "stdin-pw"


def test_password_stdin_empty_exits(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    with pytest.raises(SystemExit):
        resolve_credentials(_parse("--password-stdin"))


def test_password_file(tmp_path):
    f = tmp_path / "pw"
    f.write_text("file-pw\n", encoding="utf-8")
    f.chmod(0o600)
    assert resolve_credentials(_parse("--password-file", str(f)))[1] == "file-pw"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_password_file_world_readable_warns(tmp_path, caplog):
    f = tmp_path / "pw"
    f.write_text("file-pw\n", encoding="utf-8")
    f.chmod(0o644)
    with caplog.at_level("WARNING"):
        resolve_credentials(_parse("--password-file", str(f)))
    assert "chmod 600" in caplog.text
    assert stat.S_IMODE(f.stat().st_mode) == 0o644  # we warn, never silently alter


def test_password_file_missing_or_empty_exits(tmp_path):
    with pytest.raises(SystemExit):
        resolve_credentials(_parse("--password-file", str(tmp_path / "nope")))
    empty = tmp_path / "empty"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(SystemExit):
        resolve_credentials(_parse("--password-file", str(empty)))


def test_precedence_stdin_over_file_over_env_over_flag(monkeypatch, tmp_path):
    f = tmp_path / "pw"
    f.write_text("file-pw\n", encoding="utf-8")
    f.chmod(0o600)
    monkeypatch.setenv("NG_PROBE_PASSWORD", "env-pw")
    monkeypatch.setattr(sys, "stdin", io.StringIO("stdin-pw\n"))
    assert resolve_credentials(
        _parse("--password-stdin", "--password-file", str(f), "-p", "flag-pw"))[1] == "stdin-pw"
    assert resolve_credentials(
        _parse("--password-file", str(f), "-p", "flag-pw"))[1] == "file-pw"
    assert resolve_credentials(_parse("-p", "flag-pw"))[1] == "env-pw"


def test_deprecated_flag_still_works_but_warns_and_scrubs_argv(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["ng-probe", "--password", "hunter2", "--once"])
    _, pw = resolve_credentials(_parse("--password", "hunter2"))
    assert pw == "hunter2"
    err = capsys.readouterr().err
    assert "deprecated" in err.lower()
    assert "hunter2" not in err
    assert "hunter2" not in " ".join(sys.argv)


def test_argv_scrub_handles_equals_and_short_forms(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["ng-probe", "--password=hunter2", "-p", "x2"])
    resolve_credentials(_parse())
    assert "hunter2" not in " ".join(sys.argv)
    assert "x2" not in sys.argv


@pytest.mark.parametrize("module", [
    "network_guardian.agent.probe", "network_guardian.agent.sentinel"])
def test_help_documents_safe_options_and_deprecation(module, monkeypatch, capsys):
    import importlib
    mod = importlib.import_module(module)
    monkeypatch.setattr(sys, "argv", ["prog", "--help"])
    with pytest.raises(SystemExit):
        mod.main()
    out = capsys.readouterr().out
    for flag in ("--password-stdin", "--password-file", "NG_PROBE_PASSWORD", "DEPRECATED"):
        assert flag in out.replace("\n", " ").replace("  ", " ") or flag in out


def test_runner_scripts_do_not_pass_placeholder_password():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    for name in ("run_local_probe.py", "run_persistent_probe.py"):
        assert '"--password"' not in (root / name).read_text(encoding="utf-8")
