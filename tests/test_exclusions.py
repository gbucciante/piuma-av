"""Cartelle e file esclusi dal menu dell'icona."""

import os
import time

import pytest

from piuma.cli import main
from piuma.config import Config
from piuma.engine import BaseEngine, ScanResult
from piuma.exclusions import (add_exclusion, exclusions_file, read_exclusions, remove_exclusion,
                              risky_reason)
from piuma.scanner import Scanner


class EvilNameEngine(BaseEngine):
    name = "finto"

    def scan_file(self, path):
        bad = "evil" in os.path.basename(path)
        return ScanResult(path, bad, "Test.Evil" if bad else None)


@pytest.fixture
def cfg(tmp_path):
    c = Config(data_dir=tmp_path / "data")
    c.data_dir.mkdir()
    c.notifications = False
    c.action = "report"
    return c


def _recheck(sc):
    sc._user_checked = 0.0      # salta l'attesa di 2 secondi tra un controllo e l'altro


def test_add_remove_persist(tmp_path):
    data = tmp_path / "data"
    folder = tmp_path / "giochi"
    folder.mkdir()
    assert read_exclusions(data) == []
    assert add_exclusion(data, str(folder))
    assert not add_exclusion(data, str(folder) + os.sep)        # stesso percorso: niente doppioni
    assert read_exclusions(data) == [str(folder)]
    assert remove_exclusion(data, str(folder))
    assert not remove_exclusion(data, str(folder))
    assert read_exclusions(data) == []


def test_corrupt_file_is_ignored(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    exclusions_file(data).write_text("{rotto", encoding="utf-8")
    assert read_exclusions(data) == []
    exclusions_file(data).write_text('{"paths": "non una lista"}', encoding="utf-8")
    assert read_exclusions(data) == []


def test_scanner_follows_menu_changes(cfg, tmp_path):
    folder = tmp_path / "vm"
    folder.mkdir()
    (folder / "evil.exe").write_bytes(b"MZ")
    single = tmp_path / "evil_tool.exe"
    single.write_bytes(b"MZ")
    sc = Scanner(cfg, EvilNameEngine())

    assert len(sc.scan_paths([str(tmp_path)]).threats) == 2

    add_exclusion(cfg.data_dir, str(folder))
    add_exclusion(cfg.data_dir, str(single))
    _recheck(sc)
    assert sc.is_excluded(str(folder / "evil.exe")) and sc.is_excluded(str(single))
    assert not sc.is_excluded(str(tmp_path / "vm2" / "evil.exe"))     # solo quella cartella
    assert sc.scan_paths([str(tmp_path)]).threats == []
    assert sc.scan_file(str(single)) is None

    remove_exclusion(cfg.data_dir, str(folder))
    time.sleep(0.01)
    _recheck(sc)
    assert [t[0] for t in sc.scan_paths([str(tmp_path)]).threats] == [str(folder / "evil.exe")]


def test_config_file_exclusions_still_work(cfg, tmp_path):
    cfg.exclude = [str(tmp_path / "backup")]
    sc = Scanner(cfg, EvilNameEngine())
    assert sc.is_excluded(str(tmp_path / "backup" / "x.exe"))


def test_risky_paths(tmp_path):
    assert risky_reason(os.path.abspath(os.sep)) == "e' un disco intero"
    assert risky_reason(os.path.expanduser("~")) is not None
    assert risky_reason(os.path.join(os.path.expanduser("~"), "Downloads")) is not None
    assert risky_reason(str(tmp_path / "giochi")) is None


def test_cli(tmp_path, capsys):
    data = tmp_path / "data"
    conf = tmp_path / "config.toml"
    conf.write_text(f'[general]\ndata_dir = "{data.as_posix()}"\n', encoding="utf-8")
    folder = tmp_path / "giochi"
    folder.mkdir()
    assert main(["--config", str(conf), "exclude"]) == 0
    assert "Nessuna esclusione" in capsys.readouterr().out
    assert main(["--config", str(conf), "exclude", "add", str(folder)]) == 0
    assert main(["--config", str(conf), "exclude", "list"]) == 0
    assert str(folder) in capsys.readouterr().out
    assert main(["--config", str(conf), "exclude", "add", str(tmp_path / "manca")]) == 2
    assert main(["--config", str(conf), "exclude", "remove", str(folder)]) == 0
    assert read_exclusions(data) == []
