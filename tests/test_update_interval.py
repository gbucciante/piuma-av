"""Intervallo di aggiornamento scelto dal menu e scudo arancione (0.6.5)."""

import json
import time

from piuma.config import Config, load_config
from piuma.service import STALE_AFTER, Service, is_stale
from piuma.updater import (DEFAULT_INTERVAL, INTERVAL_CHOICES, describe_interval,
                           read_interval, set_interval)


def _conf(tmp_path, extra=""):
    data = tmp_path / "data"
    conf = tmp_path / "config.toml"
    conf.write_text(f'[general]\ndata_dir = "{data.as_posix()}"\n{extra}', encoding="utf-8")
    return conf, data


def test_default_is_4_hours(tmp_path):
    conf, data = _conf(tmp_path)
    assert DEFAULT_INTERVAL == 4 and 4 in INTERVAL_CHOICES
    assert read_interval(data) is None
    assert load_config(conf).update.interval_hours == 4


def test_menu_choice_persists_and_wins_over_toml(tmp_path):
    conf, data = _conf(tmp_path, "[update]\ninterval_hours = 6\n")
    assert load_config(conf).update.interval_hours == 6
    set_interval(data, 12)
    assert read_interval(data) == 12
    assert load_config(conf).update.interval_hours == 12      # sopravvive al riavvio
    set_interval(data, 0.1)                                     # mai sotto 1 ora
    assert load_config(conf).update.interval_hours == 1


def test_corrupt_interval_file_is_ignored(tmp_path):
    conf, data = _conf(tmp_path)
    data.mkdir()
    (data / "update_interval.json").write_text("{rotto", encoding="utf-8")
    assert load_config(conf).update.interval_hours == 4


def test_running_service_picks_up_new_interval(tmp_path):
    cfg = Config(data_dir=tmp_path / "data")
    cfg.data_dir.mkdir()
    svc = Service.__new__(Service)       # senza motori: serve solo la lettura dell'intervallo
    svc.cfg = cfg
    assert svc._update_interval() == 4
    set_interval(cfg.data_dir, 24)
    assert svc._update_interval() == 24 and cfg.update.interval_hours == 24


def test_describe_interval():
    assert describe_interval(1) == "ogni ora"
    assert describe_interval(4.0) == "ogni 4 ore"


def test_stale_after_two_days(tmp_path):
    cfg = Config(data_dir=tmp_path / "data")
    cfg.data_dir.mkdir()
    assert is_stale(cfg)                                       # mai aggiornato
    now = time.time()
    cfg.state_file.write_text(json.dumps({"update": now - 3600}), encoding="utf-8")
    assert not is_stale(cfg, now)
    cfg.state_file.write_text(json.dumps({"update": now - STALE_AFTER + 60}), encoding="utf-8")
    assert not is_stale(cfg, now)
    cfg.state_file.write_text(json.dumps({"update": now - STALE_AFTER - 60}), encoding="utf-8")
    assert is_stale(cfg, now)
