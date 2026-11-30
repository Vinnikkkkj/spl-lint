import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from spl_lint import rules as r  # noqa: E402

MACROS = r.build_macros([
    {"name": "idx", "content": {"definition": "index=web sourcetype=access"}},
    {"name": "wide", "content": {"definition": "index=*"}},
    {"name": "pair(2)", "content": {"definition": "$a$=$b$", "args": "a,b"}},
    {"name": "outer", "content": {"definition": "`idx` status=500"}},
    {"name": "ev", "content": {"definition": "now()", "iseval": "1"}},
])


def entry(search="index=web error | stats count by host", **c):
    base = {"search": search, "is_scheduled": "1", "cron_schedule": "*/15 * * * *", "dispatch.earliest_time": "-15m",
            "dispatch.latest_time": "now", "alert_type": "always", "actions": "", "description": "ok"}
    base.update(c)
    return {"name": "t", "content": base, "acl": {"app": "search", "owner": "admin", "sharing": "app"}}


def ids(search="index=web error | stats count by host", families=r.FAMILIES, macros=MACROS, **c):
    return sorted(f["rule"] for f in r.lint(r.build_ctx(entry(search, **c), macros), families))


def test_split_pipeline_respeita_aspas_e_subsearch():
    assert r.split_pipeline('index=a "x|y" | stats count [ search index=b | head 1 ] | sort 0 -count') == [
        'index=a "x|y" ', " stats count [ search index=b | head 1 ] ", " sort 0 -count"]


def test_subsearches_aninhados():
    spl = "index=a [ search index=b [ search index=c | head 1 ] | head 2 ]"
    assert len(r.all_pipelines(spl)) == 3
    assert r.strip_subsearches(spl) == "index=a []"


def test_macros_args_aninhadas_e_inexistente():
    out = r.expand_macros("`pair(user, admin)` `outer` `nada` `ev` `pair(1)`", MACROS)
    assert "user=admin" in out["spl"] and "index=web sourcetype=access status=500" in out["spl"]
    assert out["unresolved"] == ["nada", "pair"]
    assert out["skipped"] == ["ev"]


def test_macro_profundidade_limitada():
    loop = r.build_macros([{"name": "a", "content": {"definition": "`a` x"}}])
    assert r.expand_macros("`a`", loop, depth=3)["spl"].count("x") == 3


@pytest.mark.parametrize("cron,runs,gap", [("*/5 * * * *", 12, 5), ("*/4 * * * *", 15, 4), ("0,30 * * * *", 2, 30),
                                           ("0 8 * * *", 1, 1440), ("0 8 * * 1", 1, 10080), ("5-10/5 9-17 * * 1-5", 2, 5)])
def test_cron_stats(cron, runs, gap):
    assert r.cron_stats(cron) == {"runs_per_hour": runs, "min_gap_minutes": gap}


@pytest.mark.parametrize("cron", ["", "* * * *", "61 * * * *", "*/0 * * * *", "a b c d e", "5-1 * * * *"])
def test_cron_invalido(cron):
    assert r.cron_stats(cron) is None


@pytest.mark.parametrize("e,l,w", [("-5m", "now", 300), ("-24h@h", "@h", 86400), ("-1d@d", "-0d@d", 86400),
                                   ("-2h", "-1h", 3600), ("0", "now", None), ("", "now", None), ("rt-5m", "rt", None)])
def test_window(e, l, w):
    assert r.window_seconds(e, l) == w


def test_busca_limpa_sem_achados():
    assert ids() == []


def test_c001_frequencia():
    assert "C001" in ids(cron_schedule="*/4 * * * *")
    assert "C001" not in ids(cron_schedule="*/5 * * * *")


def test_c002_realtime():
    assert "C002" in ids(**{"dispatch.earliest_time": "rt-5m", "dispatch.latest_time": "rt"})


def test_c003_sem_janela_so_quando_agendada():
    assert "C003" in ids(**{"dispatch.earliest_time": ""})
    assert "C003" not in ids(is_scheduled="0", **{"dispatch.earliest_time": ""})


def test_c004_tscollect_e_c005_index_curinga():
    assert "C004" in ids("index=a | tscollect namespace=x")
    assert "C005" in ids("index=* error")
    assert "C005" in ids("`wide` error")
    assert "C005" not in ids("index=_* error")
    assert "C005" not in ids("index=web error")


def test_p001_sem_index():
    assert "P001" in ids("sourcetype=access error")
    assert "P001" not in ids("| tstats count where index=a")
    assert "P001" not in ids("`idx` error")
    assert "P001" not in ids("eventtype=web_error")


def test_p001_ignora_comando_gerador_em_subsearch():
    assert "P001" not in ids("index=a | append [savedsearch outra] | head 1")
    assert "P001" not in ids("index=a | append [inputlookup x.csv] | head 1")
    assert "P001" in ids("index=a | append [error OR failed] | head 1")


def test_p001_em_subsearch():
    assert "P001" in ids("index=a [ search sourcetype=x | head 1 | fields host ]")


def test_p002_curinga_inicial():
    assert "P002" in ids("index=web *error")
    assert "P002" in ids("index=web host=*srv01")
    assert "P002" not in ids("index=* host=srv*")


@pytest.mark.parametrize("spl,rule", [("index=a | join host [ search index=b ]", "P003"), ("index=a | transaction host", "P004"),
                                      ("index=a | append [ search index=b ]", "P005"), ("index=a | sort -count", "P006"),
                                      ("| rest /services/server/info", "P009"),
                                      ("index=a | head 1 | join x [ | inputlookup y ]", "P003")])
def test_regras_de_comando(spl, rule):
    assert rule in ids(spl)


def test_p006_sort_com_limite_nao_dispara():
    assert "P006" not in ids("index=a | sort 0 -count")
    assert "P006" not in ids("index=a | sort limit=5 -count")
    assert "P009" not in ids("| rest splunk_server=local /services/server/info")


def test_p007_all_time():
    assert "P007" in ids(**{"dispatch.earliest_time": "0"})


def test_q001_sem_acao():
    assert "Q001" in ids(alert_type="number of events")
    assert "Q001" not in ids(alert_type="number of events", actions="email")
    assert "Q001" not in ids(alert_type="number of events", **{"alert.track": "1"})
    assert "Q001" not in ids()


def test_tipos_reais_da_rest_sao_booleanos_json():
    real = dict(alert_type="number of events", is_scheduled=True, disabled=False, **{"alert.track": True, "alert.suppress": True})
    assert "Q001" not in ids(**real)
    assert "Q001" in ids(alert_type="number of events", is_scheduled=True, **{"alert.track": False})
    assert r.build_ctx(entry(**real), MACROS)["scheduled"] is True
    assert r.build_ctx(entry(is_scheduled=False), MACROS)["scheduled"] is False
    assert r.build_ctx(entry(**{"alert.suppress": None}), MACROS)["suppress"] is False


def test_q002_janela_menor_que_cron():
    assert "Q002" in ids(**{"dispatch.earliest_time": "-5m"}, cron_schedule="*/15 * * * *")
    assert "Q002" not in ids(**{"dispatch.earliest_time": "-15m"}, cron_schedule="*/15 * * * *")


def test_q003_count_sempre_dispara():
    kw = dict(alert_type="number of events", alert_comparator="greater than", alert_threshold="0", actions="email")
    assert "Q003" in ids("index=a error | stats count", **kw)
    assert "Q003" not in ids("index=a error | stats count | where count>0", **kw)
    assert "Q003" not in ids("index=a error | stats count by host", **kw)
    assert "Q003" not in ids("index=a error | stats count", **{**kw, "alert_threshold": "5"})


def test_q004_q006_q007_q008():
    assert "Q004" in ids(alert_type="number of events", actions="email")
    assert "Q004" not in ids(alert_type="number of events", actions="email", **{"alert.suppress": "1"})
    assert "Q006" in ids(description="")
    assert "Q007" in ids("`nada` error")
    assert "Q008" in ids(cron_schedule="99 * * * *")


def test_familias_filtram():
    assert ids("index=* error", families=("performance",)) == []
    assert ids("index=* error", families=("cloud",)) == ["C005"]


def test_score():
    f = r.lint(r.build_ctx(entry("index=* | join x [ search index=b ]", description=""), MACROS))
    assert r.score(f) == 100 - 25 - 10 - 3
    assert r.score([{"severity": "high"}] * 5) == 0
