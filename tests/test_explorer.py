"""Voce "Scansiona con PiumaAV" del menu di Esplora risorse."""

import os
import subprocess
import sys
import textwrap

import pytest

from piuma import explorer
from piuma.config import IS_WINDOWS, Config
from piuma.engine import BaseEngine, ScanResult


class EvilNameEngine(BaseEngine):
    name = "finto"

    def scan_file(self, path):
        bad = "evil" in os.path.basename(path)
        return ScanResult(path, bad, "Test.Evil" if bad else None)


@pytest.fixture
def cfg(tmp_path):
    c = Config(data_dir=tmp_path / "data")
    c.notifications = False
    return c


def test_build_command_quotes_everything():
    cmd = explorer.build_command("%1", [r"C:\Program Files\Python\python.exe",
                                        r"C:\Program Files\PiumaAV\piuma_run.py"])
    assert cmd == ('"C:\\Program Files\\Python\\python.exe" "C:\\Program Files\\PiumaAV\\piuma_run.py" '
                   'explorer-scan "%1"')


def test_batch_collects_paths_from_several_processes(tmp_path):
    b = explorer.Batch(tmp_path / "q", wait=0.05)
    b.add(["a"])
    explorer.Batch(tmp_path / "q").add(["b", "a"])     # altro elemento della stessa selezione
    assert list(b.rounds()) == [["a", "b"]]
    assert not b.pending()


def test_batch_only_one_window(tmp_path):
    leader = explorer.Batch(tmp_path / "q")
    assert leader.acquire()
    other = explorer.Batch(tmp_path / "q", wait=0)
    other.add(["x"])
    assert list(other.rounds()) == []                  # ci pensa la finestra gia' aperta
    leader.release()
    assert list(other.rounds()) == [["x"]]


def test_batch_lock_freed_when_process_dies(tmp_path):
    code = textwrap.dedent(f"""
        import sys; sys.path.insert(0, {os.getcwd()!r})
        from pathlib import Path
        from piuma.explorer import Batch
        assert Batch(Path({str(tmp_path / 'q')!r})).acquire()
    """)
    subprocess.run([sys.executable, "-c", code], check=True)
    b = explorer.Batch(tmp_path / "q", wait=0)
    b.add(["y"])
    assert list(b.rounds()) == [["y"]]


def test_menu_scan_reports_threats(cfg, tmp_path, capsys, monkeypatch):
    d = tmp_path / "scarichi"
    d.mkdir()
    (d / "ok.txt").write_text("ciao")
    (d / "evil.exe").write_text("x")
    monkeypatch.setattr(explorer, "can_quarantine", lambda c: True)
    code = explorer.run_menu_scan(cfg, [str(d)], pause=False, use_batch=False, engine=EvilNameEngine())
    out = capsys.readouterr().out
    assert code == 1
    assert "evil.exe" in out and "Minacce         : 1" in out
    assert not (d / "evil.exe").exists()                # messo in quarantena


def test_menu_scan_without_permissions_only_reports(cfg, tmp_path, capsys, monkeypatch):
    f = tmp_path / "evil.bin"
    f.write_text("x")
    monkeypatch.setattr(explorer, "can_quarantine", lambda c: False)
    asked = []
    monkeypatch.setattr(explorer, "_ask", lambda q: asked.append(q) or False)
    code = explorer.run_menu_scan(cfg, [str(f)], pause=False, use_batch=False, engine=EvilNameEngine())
    out = capsys.readouterr().out
    assert code == 1 and f.exists()                     # nessuna modifica senza permessi
    assert "amministratore" in out and asked


def test_menu_scan_clean(cfg, tmp_path, capsys):
    f = tmp_path / "pulito.txt"
    f.write_text("ok")
    code = explorer.run_menu_scan(cfg, [str(f)], pause=False, use_batch=False, engine=EvilNameEngine())
    assert code == 0 and "Nessuna minaccia" in capsys.readouterr().out


@pytest.mark.skipif(not IS_WINDOWS, reason="registro di Windows")
def test_registry_install_and_remove(monkeypatch, tmp_path):
    import winreg
    # chiave di prova invece di Software\Classes, per non toccare il menu vero
    monkeypatch.setattr(explorer, "CLASSES", r"Software\PiumaAV-test\Classes")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    try:
        keys = explorer.install(["python.exe", "piuma_run.py"])
        assert len(keys) == 6 and explorer.installed()
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\PiumaAV-test\Classes\Directory\Background\shell\PiumaAV.Scan\command") as k:
            assert winreg.QueryValueEx(k, "")[0] == '"python.exe" "piuma_run.py" explorer-scan "%V"'
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\PiumaAV-test\Classes\Directory\shell\PiumaAV.Trust\command") as k:
            assert winreg.QueryValueEx(k, "")[0] == '"python.exe" "piuma_run.py" explorer-trust "%1"'
        assert explorer.remove() == 6 and not explorer.installed()
    finally:
        explorer.remove()
        for sub in (r"Software\PiumaAV-test\Classes\Directory\Background\shell",
                    r"Software\PiumaAV-test\Classes\Directory\Background",
                    r"Software\PiumaAV-test\Classes\Directory\shell",
                    r"Software\PiumaAV-test\Classes\Directory",
                    r"Software\PiumaAV-test\Classes\Drive\shell", r"Software\PiumaAV-test\Classes\Drive",
                    r"Software\PiumaAV-test\Classes\*\shell", r"Software\PiumaAV-test\Classes\*",
                    r"Software\PiumaAV-test\Classes", r"Software\PiumaAV-test"):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except OSError:
                pass


def test_cli_explorer_scan(tmp_path, monkeypatch):
    from piuma.cli import build_parser
    args = build_parser().parse_args(["explorer-scan", "--no-batch", "--no-pause", "C:\\a b"])
    assert args.paths == ["C:\\a b"] and args.no_batch and args.no_pause
