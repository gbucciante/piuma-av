"""File e cartelle segnati come sicuri: mai bloccati, messi in quarantena o segnalati."""

import os

import pytest

from piuma import explorer, history
from piuma import trusted as tr
from piuma.cli import build_parser, main
from piuma.config import Config
from piuma.exclusions import read_exclusions
from piuma.netguard import NetGuard
from piuma.scanner import Scanner
from piuma.statuswin import mark_safe_item, safe_rows, unmark_safe_item

from test_piuma import EICAR, FakeEngine


@pytest.fixture
def cfg(tmp_path):
    c = Config(data_dir=tmp_path / "data")
    c.notifications = False
    return c


@pytest.fixture
def virus(tmp_path):
    f = tmp_path / "strumento.exe"
    f.write_bytes(b"MZ" + EICAR)
    return f


def test_trusted_file_is_ignored_by_every_scan(cfg, virus):
    scanner = Scanner(cfg, FakeEngine())
    tr.trust_file(cfg.data_dir, str(virus))
    res = scanner.scan_file(str(virus), source="tempo reale")
    assert res is not None and not res.infected          # nessuna minaccia mostrata
    assert virus.exists() and not scanner.quarantine.list()
    report = scanner.scan_paths([str(virus.parent)])
    assert report.threats == [] and virus.exists()
    assert history.load(cfg.data_dir) == []


def test_trust_follows_content_not_path(cfg, virus, tmp_path):
    tr.trust_file(cfg.data_dir, str(virus))
    moved = tmp_path / "altrove" / "rinominato.exe"
    moved.parent.mkdir()
    os.replace(virus, moved)
    assert tr.is_trusted(cfg.data_dir, str(moved))       # spostato: ancora sicuro
    moved.write_bytes(b"MZ" + EICAR + b"modificato")
    assert not tr.is_trusted(cfg.data_dir, str(moved))   # cambiato: di nuovo controllato
    scanner = Scanner(cfg, FakeEngine())
    assert scanner.scan_file(str(moved)).infected and not moved.exists()


def test_untrust_by_path_and_by_hash(cfg, virus):
    digest, added = tr.trust_file(cfg.data_dir, str(virus))
    assert added and not tr.trust_file(cfg.data_dir, str(virus))[1]
    assert tr.untrust(cfg.data_dir, str(virus)) == [digest]
    assert not tr.is_trusted(cfg.data_dir, str(virus))
    tr.trust_file(cfg.data_dir, str(virus))
    virus.unlink()                                       # anche se il file non c'e' piu'
    assert tr.untrust(cfg.data_dir, digest.upper()) == [digest]
    assert tr.trusted(cfg.data_dir) == {}


def test_safe_folder_covers_everything_inside(cfg, tmp_path):
    folder = tmp_path / "progetti"
    (folder / "sub").mkdir(parents=True)
    inside = folder / "sub" / "a.exe"
    inside.write_bytes(EICAR)
    assert tr.mark_safe(cfg.data_dir, str(folder)) == ("cartella", True)
    later = folder / "aggiunto-dopo.exe"
    later.write_bytes(EICAR)
    scanner = Scanner(cfg, FakeEngine())
    assert scanner.scan_paths([str(tmp_path)]).threats == []
    assert inside.exists() and later.exists()
    assert tr.is_safe(cfg, str(later)) and not tr.is_safe(cfg, str(tmp_path / "fuori.exe"))
    assert tr.unmark_safe(cfg.data_dir, str(folder))
    assert read_exclusions(cfg.data_dir) == []


def test_processes_with_trusted_file_are_not_killed(cfg, virus, monkeypatch):
    from piuma import procscan
    killed = []
    monkeypatch.setattr(procscan, "_kill", lambda pids: killed.append(pids) or list(pids))
    import psutil
    monkeypatch.setattr(psutil, "pids", lambda: [1])
    tr.trust_file(cfg.data_dir, str(virus))
    rep = procscan.scan_processes(cfg, Scanner(cfg, FakeEngine()), memory=False,
                                  images_fn=lambda mods: {str(virus): {123}})
    assert rep.threats == [] and killed == [] and virus.exists()


def test_behavior_ignores_trusted_program(cfg, virus):
    from piuma.behavior import BehaviorMonitor

    class Proc:
        pid = 99

        def oneshot(self):
            import contextlib
            return contextlib.nullcontext()

        def name(self):
            return "powershell.exe"

        def cmdline(self):
            return ["powershell", "Set-MpPreference", "-DisableRealtimeMonitoring", "$true"]

        def parent(self):
            return None

        def exe(self):
            return str(virus)

        def kill(self):
            kills.append(self.pid)

    alerts, kills = [], []
    mon = BehaviorMonitor(cfg, alert=lambda *a: alerts.append(a))
    assert mon.inspect(Proc())                      # non sicuro: segnalato
    tr.trust_file(cfg.data_dir, str(virus))
    alerts.clear()
    kills.clear()
    assert mon.inspect(Proc()) == [] and alerts == [] and kills == []


def test_netguard_does_not_block_trusted(cfg, virus, monkeypatch):
    ng = NetGuard(cfg, runner=lambda cmd: None)
    monkeypatch.setattr("piuma.netguard.user_writable_roots", lambda: [os.path.normcase(str(virus.parent))])
    monkeypatch.setattr(ng, "signed", lambda exe: False)
    assert ng.should_block(str(virus))
    tr.trust_file(cfg.data_dir, str(virus))
    assert not ng.should_block(str(virus))


def test_window_mark_and_unmark(cfg, virus, tmp_path):
    folder = tmp_path / "cartella"
    folder.mkdir()
    assert mark_safe_item(cfg, str(virus)) == "file"
    assert mark_safe_item(cfg, str(folder)) == "cartella"
    rows = safe_rows(cfg)
    assert {r[1] for r in rows} == {"File", "Cartella"}
    assert any("segnato come sicuro" in e.outcome for e in history.load(cfg.data_dir))
    for key, *_ in rows:
        unmark_safe_item(cfg, key)
    assert safe_rows(cfg) == []


def test_cli_trust(cfg, virus, tmp_path, capsys, monkeypatch):
    conf = tmp_path / "piuma.toml"
    conf.write_text(f'[general]\ndata_dir = "{cfg.data_dir.as_posix()}"\n', encoding="utf-8")
    assert main(["--config", str(conf), "trust", "add", str(virus)]) == 0
    assert "File segnato come sicuro" in capsys.readouterr().out
    assert tr.is_trusted(cfg.data_dir, str(virus))
    assert main(["--config", str(conf), "sicuri", "list"]) == 0
    assert str(virus) in capsys.readouterr().out
    assert main(["--config", str(conf), "trust", "remove", str(virus)]) == 0
    assert main(["--config", str(conf), "trust", "remove", str(virus)]) == 1
    assert build_parser().parse_args(["explorer-trust", "--confirmed", "x"]).confirmed


def test_explorer_trust_asks_then_marks(cfg, virus, capsys):
    rc = explorer.run_menu_trust(cfg, [str(virus)], pause=False, use_batch=False, ask=lambda q, default: False)
    assert rc == 0 and not tr.is_trusted(cfg.data_dir, str(virus))
    rc = explorer.run_menu_trust(cfg, [str(virus)], pause=False, use_batch=False, ask=lambda q, default: True)
    assert rc == 0 and tr.is_trusted(cfg.data_dir, str(virus))
    assert "segnato come sicuro" in capsys.readouterr().out


def test_explorer_trust_elevates_without_permissions(cfg, virus, monkeypatch, capsys):
    def denied(*a):
        raise PermissionError("accesso negato")
    monkeypatch.setattr(tr, "mark_safe", denied)
    calls = []
    monkeypatch.setattr(explorer, "elevate", lambda args: calls.append(args) or True)
    explorer.run_menu_trust(cfg, [str(virus)], pause=False, use_batch=False, confirmed=True)
    assert calls == [["explorer-trust", "--no-batch", "--confirmed", str(virus)]]


def test_system_file_warning(monkeypatch, tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(b"MZ")
    monkeypatch.setattr("piuma.procscan.is_system_file", lambda p: True)
    assert "sistema" in tr.risky_reason(str(f))
