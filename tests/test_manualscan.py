"""Scansioni manuali dal menu dell'icona (0.6.4)."""

import os

from piuma.config import Config
from piuma.engine import BaseEngine, ScanResult
from piuma.manualscan import ManualScans, list_drives, report_only_config


class EvilEngine(BaseEngine):
    name = "finto"

    def scan_file(self, path):
        bad = "evil" in os.path.basename(path)
        return ScanResult(path, bad, "Test.Evil" if bad else None)


def _setup(tmp_path):
    cfg = Config(data_dir=tmp_path / "data")
    cfg.data_dir.mkdir()
    cfg.notifications = False
    d = tmp_path / "docs"
    d.mkdir()
    (d / "ok.txt").write_text("ciao")
    (d / "evil.txt").write_text("x")
    msgs = []
    scans = ManualScans(cfg, lambda: EvilEngine(), notify_fn=lambda t, m: msgs.append((t, m)))
    return cfg, d, scans, msgs


def test_folder_scan_quarantines_and_notifies(tmp_path):
    cfg, d, scans, msgs = _setup(tmp_path)
    assert scans.start("files", [str(d)], "cartella docs", wait=True)
    assert not (d / "evil.txt").exists()                 # messo in quarantena
    title, body = msgs[-1]
    assert "terminata" in title and "2 file" in body and "MINACCE TROVATE: 1" in body
    assert not scans.running


def test_report_only_leaves_file_and_global_config(tmp_path):
    cfg, d, scans, msgs = _setup(tmp_path)
    scans.report_only = True
    scans.start("files", [str(d)], "cartella docs", wait=True)
    assert (d / "evil.txt").exists()
    assert cfg.action == "quarantine"                    # la protezione resta invariata
    assert "solo segnalazione" in msgs[-1][1]


def test_report_only_config_does_not_touch_original():
    cfg = Config()
    c = report_only_config(cfg)
    assert c.action == "report" and not c.processes.kill_infected
    assert cfg.action == "quarantine" and cfg.processes.kill_infected == Config().processes.kill_infected


def test_one_scan_at_a_time(tmp_path):
    cfg, d, scans, msgs = _setup(tmp_path)
    scans._lock.acquire()
    scans.current = "altra"
    assert not scans.start("files", [str(d)], "x")
    assert "gia' una scansione in corso" in msgs[-1][1]


def test_stop_interrupts(tmp_path):
    cfg, d, scans, msgs = _setup(tmp_path)
    for i in range(50):
        (d / f"f{i}.txt").write_text("a")
    orig = scans._run_files

    def run_files(scanner, paths, label):
        scans.stop_event.set()                           # come "Interrompi la scansione"
        return orig(scanner, paths, label)
    scans._run_files = run_files
    scans.start("files", [str(d)], "cartella docs", wait=True)
    assert "INTERROTTA" in msgs[-1][1]


def test_list_drives_not_empty():
    drives = list_drives()
    assert drives and all(os.path.exists(p) for p, _ in drives)
