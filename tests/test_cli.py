import json

from spl_lint import cli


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
