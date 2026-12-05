"""Finestra di stato: cronologia delle minacce e gestione della quarantena."""

import json

import pytest

from piuma import history
from piuma.cli import build_parser
from piuma.config import Config
from piuma.quarantine import Quarantine, is_trusted
from piuma.scanner import Scanner
from piuma.statuswin import delete_item, format_size, history_rows, quarantine_rows, restore_item

from test_piuma import EICAR, FakeEngine


@pytest.fixture
def cfg(tmp_path):
    c = Config(data_dir=tmp_path / "data")
    c.notifications = False
    return c


def test_history_records_and_loads_newest_first(cfg):
    assert history.load(cfg.data_dir) == []
    history.record(cfg.data_dir, "C:/a.exe", "Virus.A", "tempo reale", "eliminato", when=100)
    history.record(cfg.data_dir, "C:/b.exe", "Virus.B", "scansione", "solo segnalato", when=200)
    events = history.load(cfg.data_dir)
    assert [e.path for e in events] == ["C:/b.exe", "C:/a.exe"]
    history.clear(cfg.data_dir)
    assert history.load(cfg.data_dir) == []


def test_history_skips_broken_lines_and_is_capped(cfg, monkeypatch):
    monkeypatch.setattr(history, "MAX_ENTRIES", 5)
    for i in range(8):
        history.record(cfg.data_dir, f"f{i}", "X", "s", "o", when=i)
    with open(history.history_file(cfg.data_dir), "a", encoding="utf-8") as fh:
        fh.write("non json\n")
    events = history.load(cfg.data_dir)
    assert [e.path for e in events] == ["f7", "f6", "f5", "f4", "f3"]


def test_history_never_raises(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    history.record(blocker, "p", "t", "s", "o")      # data_dir e' un file: nessuna eccezione


def test_scanner_writes_history_with_quarantine_id(tmp_path, cfg):
    bad = tmp_path / "bad.com"
    bad.write_bytes(EICAR)
    Scanner(cfg, FakeEngine()).scan_paths([str(tmp_path / "bad.com")], source="scansione manuale")
    (ev,) = history.load(cfg.data_dir)
    assert ev.path == str(bad) and ev.threat == "Test.EICAR" and ev.source == "scansione manuale"
    assert ev.quarantine_id and ev.quarantine_id in ev.outcome
    rows = history_rows(cfg)
    assert rows[0][1] == str(bad) and rows[0][4].startswith("messo in quarantena")


def test_quarantine_rows(tmp_path, cfg):
    bad = tmp_path / "cartella" / "virus.exe"
    bad.parent.mkdir()
    bad.write_bytes(EICAR * 100)
    entry = Quarantine(cfg.quarantine_dir).add(str(bad), "Test.EICAR")
    (row,) = quarantine_rows(cfg)
    assert row.id == entry.id and row.name == "virus.exe" and row.folder == str(bad.parent)
    assert row.threat == "Test.EICAR" and row.size == "6,6 KB"


def test_restore_marks_trusted_so_realtime_ignores_it(tmp_path, cfg):
    bad = tmp_path / "falso_positivo.exe"
    bad.write_bytes(EICAR)
    scanner = Scanner(cfg, FakeEngine())
    scanner.scan_paths([str(bad)])
    assert not bad.exists()
    (row,) = quarantine_rows(cfg)
    dest = restore_item(cfg, row.id)
    assert dest == str(bad) and bad.read_bytes() == EICAR
    assert quarantine_rows(cfg) == []
    assert is_trusted(cfg.data_dir, str(bad))
    # una nuova scansione (es. tempo reale) non lo rimette in quarantena
    rep = scanner.scan_paths([str(bad)])
    assert rep.threats == [] and bad.exists()
    assert history.load(cfg.data_dir)[0].outcome.startswith("ripristinato dall'utente")
    # un file diverso con lo stesso nome invece si'
    bad.write_bytes(EICAR + b"altro")
    assert scanner.scan_paths([str(bad)]).threats


def test_delete_item(tmp_path, cfg):
    bad = tmp_path / "v.exe"
    bad.write_bytes(EICAR)
    entry = Quarantine(cfg.quarantine_dir).add(str(bad), "Test.EICAR")
    delete_item(cfg, entry.id)
    assert quarantine_rows(cfg) == []
    assert list(cfg.quarantine_dir.iterdir()) == []
    assert history.load(cfg.data_dir)[0].outcome == "eliminato definitivamente dall'utente"
    assert not is_trusted(cfg.data_dir, str(bad))
    with pytest.raises(KeyError):
        delete_item(cfg, entry.id)


def test_trusted_file_is_not_listed_as_quarantine_item(tmp_path, cfg):
    from piuma.quarantine import trust
    trust(cfg.data_dir, "AB" * 32, "x")
    assert json.loads((cfg.data_dir / "fidati.json").read_text())  # fuori dalla cartella quarantena
    assert quarantine_rows(cfg) == []


def test_format_size():
    assert format_size(10) == "10 byte"
    assert format_size(2048) == "2,0 KB"
    assert format_size(5 * 1024 * 1024) == "5,0 MB"


def test_cli_has_window_command():
    args = build_parser().parse_args(["finestra", "--scheda", "minacce"])
    assert args.scheda == "minacce"
    assert build_parser().parse_args(["finestra"]).scheda == "quarantena"
