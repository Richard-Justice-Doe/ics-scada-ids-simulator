"""Multi-site support: each site's data folder is marked and kept apart."""
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "monitor"))

import sites  # noqa: E402


def test_slug():
    assert sites.slug("Plant A / Line 2") == "plant-a-line-2"
    assert sites.slug("  ") == ""
    assert sites.slug("../../etc") == "etc"


def test_claim_marks_folder_then_accepts_same_site(tmp_path):
    folder = tmp_path / "scans"
    marker = sites.claim(folder, "plant-a", "Plant A")
    assert marker == {"id": "plant-a", "name": "Plant A"}
    assert json.loads((folder / "site.json").read_text())["id"] == "plant-a"
    assert sites.claim(folder, "plant-a", "Plant A")["name"] == "Plant A"


def test_claim_refuses_other_site(tmp_path):
    sites.claim(tmp_path, "plant-a", "Plant A")
    with pytest.raises(sites.SiteMismatch, match="Plant A"):
        sites.claim(tmp_path, "plant-b", "Plant B")
    with pytest.raises(sites.SiteMismatch, match="-Site"):
        sites.claim(tmp_path, "", "")


def test_unmarked_folder_without_site_is_left_alone(tmp_path):
    assert sites.claim(tmp_path, "", "") is None
    assert not (tmp_path / "site.json").exists()


def test_list_sites(tmp_path):
    for name in ("Plant A", "Plant B"):
        scans = tmp_path / "sites" / sites.slug(name) / "scans"
        sites.claim(scans, sites.slug(name), name)
    (tmp_path / "sites" / "plant-a" / "scans" / "20260101T000000Z-abcdef").mkdir()
    (tmp_path / "sites" / "plant-a" / "scans" / "20260101T000000Z-abcdef" / "meta.json").write_text("{}")
    found = {s["name"]: s["scans"] for s in sites.list_sites(tmp_path)}
    assert found == {"Plant A": 1, "Plant B": 0}


def test_scan_meta_carries_site(tmp_path):
    from scan_runner import ScanManager
    import ipaddress
    mgr = ScanManager(str(tmp_path), "127.0.0.0/8", scanner_home=str(tmp_path),
                      detect=lambda: [ipaddress.ip_network("127.0.0.0/8")], site="Plant A",
                      python=sys.executable)
    launched = {}
    mgr._launch = lambda scan_dir, cmd, meta: launched.update(meta) or meta
    mgr.start(scope_text="127.0.0.1", ticket="T-1", authorized=True, operator="op")
    assert launched["site"] == "Plant A"


def test_console_refuses_other_sites_folder(tmp_path, monkeypatch):
    import app
    scans = tmp_path / "scans"
    sites.claim(scans, "plant-a", "Plant A")
    for key, value in {"DASHBOARD_ALLOW_NO_AUTH": "1", "SCAN_ENABLED": "1", "SCAN_OUTPUT_DIR": str(scans),
                       "SITE_ID": "plant-b", "SITE_NAME": "Plant B"}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("ANALYST_MEMORY_DIR", raising=False)
    assert app.main(["app.py"]) == 2
