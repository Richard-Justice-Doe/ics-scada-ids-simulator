"""Analyst configuration (analyst/config.py)."""
import pytest

from analyst.config import AnalystConfig


def test_defaults_are_off_and_pinned_model_name():
    cfg = AnalystConfig.load(env={})
    assert cfg.enabled is False
    assert cfg.model == "qwen2.5:7b-instruct" and cfg.embed_model == "nomic-embed-text"
    assert cfg.correlation_window == 30.0 and cfg.temperature == 0.1
    assert cfg.allow_unpinned is False


def test_env_overrides_site_file(tmp_path):
    site = tmp_path / "site.toml"
    site.write_text('[analyst]\nenabled = true\nmodel = "a:1"\ncorrelation_window = 60\n'
                    'model_digest = "sha256:abc"\n', encoding="utf-8")
    cfg = AnalystConfig.load(env={"ICS_SITE_CONFIG": str(site), "ANALYST_MODEL": "b:2",
                                  "ANALYST_MAX_INPUT_CHARS": "4000",
                                  "ANALYST_ALERT_FILES": "/a.jsonl, /b.jsonl"})
    assert cfg.enabled is True and cfg.model == "b:2" and cfg.correlation_window == 60.0
    assert cfg.model_digest == "sha256:abc" and cfg.max_input_chars == 4000
    assert cfg.alert_files == ["/a.jsonl", "/b.jsonl"]


@pytest.mark.parametrize("env", [{"ANALYST_CORRELATION_WINDOW": "0"}, {"ANALYST_MAX_INPUT_CHARS": "10"},
                                 {"ANALYST_FIELD_MAX_CHARS": "5"}])
def test_rejects_nonsense(env):
    with pytest.raises(ValueError):
        AnalystConfig.load(env=env)
