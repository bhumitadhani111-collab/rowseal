import re

import pytest
from typer.testing import CliRunner

from rowseal.cli import app

runner = CliRunner()
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def clean(text: str) -> str:
    return re.sub(r"\s+", " ", ANSI.sub("", text)).strip()


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWSEAL_PASSPHRASE", "test passphrase")
    monkeypatch.setenv("COLUMNS", "80")

    def invoke(*args):
        result = runner.invoke(app, ["--dir", str(tmp_path / "data"), *args])
        return result.exit_code, clean(result.output)

    return invoke


def test_demo_seeds_three_tenants_and_plants_two_faults(run):
    code, out = run("demo")
    assert code == 0
    assert "seeded 3 tenants, 400 employees (acme 150, beta 140, gamma 110)" in out
    assert "planted fault: employees row 291 salary" in out
    assert "planted fault: employees row 292 iban" in out


def test_verify_reports_exact_counts_and_planted_row_ids(run):
    run("demo")
    code, out = run("verify")
    assert code == 1
    assert "acme active 150 150 0 0" in out
    assert "beta active 140 140 0 0" in out
    assert "gamma active 110 108 2 0" in out
    assert "FAIL gamma employees row 291 salary: IntegrityError" in out
    assert "FAIL gamma employees row 292 iban: IntegrityError" in out


def test_clean_demo_verifies_with_exit_zero(run):
    run("demo", "--no-plant")
    code, out = run("verify")
    assert code == 0 and "FAIL" not in out


def test_crash_then_resume_completes_the_rotation(run):
    run("demo", "--no-plant")
    code, out = run("rotate-dek", "--tenant", "acme", "--batch", "50", "--crash-after", "2")
    assert code == 3
    assert "checkpoint: employees row 100, 100 rows scanned" in out
    code, out = run("rotate-dek", "--tenant", "acme", "--batch", "50")
    assert code == 0
    assert "resumed from employees row 100" in out
    assert "rewrote 50 rows in 1 batch " in out
    assert "retired 1 old DEK(s)" in out
    assert run("verify")[0] == 0


def test_rotate_kek_reports_versions(run):
    run("demo", "--no-plant")
    code, out = run("rotate-kek", "--tenant", "beta")
    assert code == 0
    assert "KEK version 1 -> 2" in out
    assert "re-wrapped 2 keys, data rows untouched" in out
    assert "destroyed old KEK versions: [1]" in out
    assert run("verify")[0] == 0


def test_shred_beta_then_verify_counts(run):
    run("demo", "--no-plant")
    assert run("shred", "--tenant", "beta") == (0, "tenant beta: KEK destroyed")
    assert run("shred", "--tenant", "beta") == (0, "tenant beta: already shredded")
    code, out = run("verify")
    assert code == 0
    assert "acme active 150 150 0 0" in out
    assert "beta shredded 140 0 0 140" in out
    assert "gamma active 110 110 0 0" in out


def test_init_creates_an_empty_setup_with_tenants(run):
    code, out = run("init", "--tenant", "solo")
    assert code == 0 and "kms.json" in out
    code, out = run("verify")
    assert code == 0 and "solo active 0 0 0 0" in out


def test_commands_fail_cleanly_without_setup_or_passphrase(run, monkeypatch):
    code, out = run("verify")
    assert code == 2 and "run `rowseal init` first" in out
    monkeypatch.delenv("ROWSEAL_PASSPHRASE")
    code, out = run("init")
    assert code == 2 and "ROWSEAL_PASSPHRASE" in out


def test_wrong_passphrase_and_second_init_are_refused(run, monkeypatch):
    run("init")
    code, out = run("init")
    assert code == 2 and "already holds a rowseal setup" in out
    monkeypatch.setenv("ROWSEAL_PASSPHRASE", "different")
    code, out = run("verify")
    assert code == 2 and "wrong passphrase" in out


def test_unknown_tenant_is_an_error_not_a_traceback(run):
    run("demo", "--no-plant")
    code, out = run("shred", "--tenant", "nobody")
    assert code == 2 and "unknown tenant" in out


def test_batch_count_is_pluralised(run):
    run("demo", "--no-plant")
    code, out = run("rotate-dek", "--tenant", "acme", "--batch", "50")
    assert code == 0 and "rewrote 150 rows in 3 batches" in out
    code, out = run("rotate-dek", "--tenant", "beta", "--batch", "500")
    assert code == 0 and "rewrote 140 rows in 1 batch " in out + " "


def test_checkpoint_counts_scanned_rows_not_rewritten_rows(run):
    run("demo", "--no-plant")
    run("rotate-dek", "--tenant", "acme", "--batch", "50", "--crash-after", "2")
    run("rotate-dek", "--tenant", "acme", "--batch", "50")  # leaves acme fully on the new DEK
    # a second rotation scans every row again and rewrites every row; the checkpoint is "scanned"
    code, out = run("rotate-dek", "--tenant", "acme", "--batch", "50", "--crash-after", "1")
    assert code == 3 and "checkpoint: employees row 50, 50 rows scanned" in out


def test_failed_demo_leaves_nothing_behind_and_can_be_rerun(run, tmp_path, monkeypatch):
    import rowseal.cli as cli

    def boom(repo, employees=None):
        repo.create_schema()
        repo.envelope.create_tenant("acme")
        raise RuntimeError("seed failed midway")

    with monkeypatch.context() as m:
        m.setattr(cli, "seed_database", boom)
        with pytest.raises(RuntimeError, match="seed failed"):
            runner.invoke(
                cli.app, ["--dir", str(tmp_path / "data"), "demo"], catch_exceptions=False
            )
    assert not (tmp_path / "data" / "kms.json").exists()
    assert not (tmp_path / "data" / "hr.db").exists()
    code, out = run("demo", "--no-plant")
    assert code == 0 and "seeded 3 tenants" in out
