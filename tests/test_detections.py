import glob
import os

import pytest

from spl_lint import rules as r

ROOT = os.path.join(os.path.dirname(__file__), "..")
FILES = sorted(glob.glob(os.path.join(ROOT, "detections", "*", "detection.spl")))


def lint_spl(spl):
    entry = {"name": "d", "acl": {}, "content": {
        "search": spl, "is_scheduled": "1", "cron_schedule": "*/15 * * * *", "dispatch.earliest_time": "-15m",
        "dispatch.latest_time": "now", "alert_type": "always", "description": "ok"}}
    return r.lint(r.build_ctx(entry, {}))


def test_existem_detecoes():
    assert len(FILES) == 4


@pytest.mark.parametrize("path", FILES, ids=lambda p: os.path.basename(os.path.dirname(p)))
def test_detecao_passa_no_linter(path):
    with open(path, encoding="utf-8") as f:
        assert lint_spl(f.read()) == []


@pytest.mark.parametrize("path", FILES, ids=lambda p: os.path.basename(os.path.dirname(p)))
def test_detecao_tem_readme_com_mitre_e_so_dados_ficticios(path):
    folder = os.path.dirname(path)
    with open(os.path.join(folder, "README.md"), encoding="utf-8") as f:
        assert "MITRE" in f.read()
    with open(path, encoding="utf-8") as f:
        assert "index=ex_" in f.read()
