import importlib.util
import json
import os
import random

from spl_lint import cli

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _gen():
    spec = importlib.util.spec_from_file_location("gen", os.path.join(ROOT, "tools", "gen_sample_data.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_cli_spl_com_problema_retorna_1(capsys):
    assert cli.main(["--spl", "index=* | tscollect namespace=x"]) == 1
    out = capsys.readouterr().out
    assert "C004" in out and "C005" in out


def test_cli_spl_limpa_retorna_0(capsys):
    assert cli.main(["--spl", "index=ex_app error | stats count by host"]) == 0
    assert "100/100" in capsys.readouterr().out


def test_cli_saved_searches_json(tmp_path, capsys):
    f = tmp_path / "s.json"
    f.write_text(json.dumps({"entry": [{"name": "x", "acl": {}, "content": {"search": "error | join host [ search index=b ]"}}]}))
    assert cli.main(["--saved-searches", str(f), "--min-severity", "medium"]) == 0
    out = capsys.readouterr().out
    assert "P001" in out and "P003" in out


def test_dados_de_teste_sao_deterministicos_e_tem_os_cenarios():
    g = _gen()
    a, b = g.build_auth(random.Random(7)), g.build_auth(random.Random(7))
    assert a == b
    assert sum(1 for r in a if r[2] == "198.51.100.7" and r[4] == "failure") == 40
    assert sum(1 for r in a if r[1] == "u03" and r[3] == "BR" and r[4] == "success" and r[0].startswith("2026-01-05T14")) >= 30
    assert {r[3] for r in a if r[1] == "u05" and r[0].startswith("2026-01-05T10")} == {"BR", "US"}


def test_dados_so_usam_faixas_reservadas():
    g = _gen()
    for r in g.build_auth(random.Random(7)):
        assert r[2].startswith(("192.0.2.", "198.51.100.", "203.0.113."))
