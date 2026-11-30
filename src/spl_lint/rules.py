import re

WEIGHT = {"high": 25, "medium": 10, "low": 3}
SEVERITY_LEVEL = {"high": 3, "medium": 2, "low": 1}
FAMILIES = ("cloud", "performance", "alert")

_MACRO = re.compile(r"`([A-Za-z0-9_.\-]+)(?:\(((?:[^`\\]|\\.)*)\))?`")
_UNITS = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "hr": 3600, "d": 86400,
          "w": 604800, "mon": 2592000, "q": 7776000, "y": 31536000}
_DOW = {"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}
_MON = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
        "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}


def _scan(spl):
    depth, quote, esc = 0, None, False
    for i, ch in enumerate(spl):
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            yield i, ch, depth, True
            continue
        if ch in '"`':
            quote = ch
            yield i, ch, depth, True
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(0, depth - 1)
        yield i, ch, depth, False


def split_pipeline(spl):
    parts, start = [], 0
    for i, ch, depth, quoted in _scan(spl):
        if ch == "|" and depth == 0 and not quoted:
            parts.append(spl[start:i])
            start = i + 1
    parts.append(spl[start:])
    return parts


def subsearches(spl):
    out, start = [], None
    for i, ch, depth, quoted in _scan(spl):
        if quoted:
            continue
        if ch == "[" and depth == 1:
            start = i + 1
        elif ch == "]" and depth == 0 and start is not None:
            out.append(spl[start:i])
            start = None
    return out


def strip_subsearches(spl):
    out, skip = [], False
    for i, ch, depth, quoted in _scan(spl):
        if quoted:
            if not skip:
                out.append(ch)
            continue
        if ch == "[" and depth == 1:
            skip = True
            out.append("[")
        elif ch == "]" and depth == 0:
            skip = False
            out.append("]")
        elif not skip:
            out.append(ch)
    return "".join(out)


def all_pipelines(spl):
    out = [spl]
    for sub in subsearches(spl):
        out += all_pipelines(sub)
    return out


def command_name(segment, first=False):
    if first:
        return "search"
    m = re.match(r"\s*([A-Za-z_]\w*)", segment)
    return m.group(1).lower() if m else ""


def _segments(pipeline):
    return [(command_name(s, first=(i == 0)), s) for i, s in enumerate(split_pipeline(strip_subsearches(pipeline)))]


def _split_args(raw):
    args, buf, depth, quote = [], [], 0, None
    for ch in raw:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch == '"':
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    args.append("".join(buf).strip())
    return args


def build_macros(entries):
    macros = {}
    for e in entries:
        m = re.fullmatch(r"(.+?)(?:\((\d+)\))?", e.get("name", ""))
        if not m:
            continue
        c = e.get("content", {})
        names = [a.strip() for a in str(c.get("args", "") or "").split(",") if a.strip()]
        macros[(m.group(1), int(m.group(2) or 0))] = {
            "def": c.get("definition", "") or "", "args": names,
            "iseval": str(c.get("iseval", "0")).strip().lower() in ("1", "true"),
        }
    return macros


def expand_macros(spl, macros, depth=3):
    unresolved, expanded, skipped = [], [], []

    def sub(m):
        name = m.group(1)
        args = _split_args(m.group(2)) if m.group(2) is not None else []
        mac = macros.get((name, len(args)))
        if mac is None:
            if name not in unresolved:
                unresolved.append(name)
            return m.group(0)
        if mac["iseval"]:
            if name not in skipped:
                skipped.append(name)
            return m.group(0)
        text = mac["def"]
        for arg_name, value in zip(mac["args"], args):
            text = text.replace("$" + arg_name + "$", value)
        if name not in expanded:
            expanded.append(name)
        return text

    for _ in range(depth):
        new = _MACRO.sub(sub, spl)
        if new == spl:
            break
        spl = new
    return {"spl": spl, "unresolved": unresolved, "expanded": expanded, "skipped": skipped}


def _num(tok, names):
    t = tok.lower()
    return names[t] if t in names else int(t)


def _cron_field(tok, lo, hi, names=None):
    out = set()
    for part in tok.split(","):
        base, slash, step = part.partition("/")
        step = int(step) if slash else 1
        if step < 1:
            raise ValueError(part)
        if base == "*":
            a, b = lo, hi
        elif "-" in base:
            x, y = base.split("-", 1)
            a, b = _num(x, names or {}), _num(y, names or {})
        else:
            a = _num(base, names or {})
            b = hi if slash else a
        if a < lo or b > hi or a > b:
            raise ValueError(part)
        out.update(range(a, b + 1, step))
    return out


def parse_cron(expr):
    fields = (expr or "").split()
    if len(fields) != 5:
        return None
    try:
        dow = _cron_field(fields[4], 0, 7, _DOW)
        return {"minutes": sorted(_cron_field(fields[0], 0, 59)),
                "hours": sorted(_cron_field(fields[1], 0, 23)),
                "dom": _cron_field(fields[2], 1, 31), "months": _cron_field(fields[3], 1, 12, _MON),
                "dow": {0 if d == 7 else d for d in dow}, "dow_star": fields[4] == "*"}
    except (ValueError, KeyError):
        return None


def cron_stats(expr):
    c = parse_cron(expr)
    if c is None:
        return None
    times = sorted(h * 60 + m for h in c["hours"] for m in c["minutes"])
    if len(times) == 1:
        gap = 10080 if (not c["dow_star"] and len(c["dow"]) == 1) else 1440
    else:
        gap = min([b - a for a, b in zip(times, times[1:])] + [times[0] + 1440 - times[-1]])
    return {"runs_per_hour": len(c["minutes"]), "min_gap_minutes": gap}


def _relative_seconds(spec):
    s = (spec or "").strip().lower()
    if s in ("now", ""):
        return 0 if s == "now" else None
    if s.startswith("@"):
        return 0
    m = re.fullmatch(r"([+-])(\d+)([a-z]+)(?:@[a-z0-9]+)?", s)
    if not m or m.group(3) not in _UNITS:
        return None
    return int(m.group(2)) * _UNITS[m.group(3)] * (1 if m.group(1) == "-" else -1)


def window_seconds(earliest, latest):
    e = _relative_seconds(earliest)
    if e is None:
        return None
    lat = (latest or "").strip()
    l = _relative_seconds(lat) if lat else 0
    return None if l is None else e - l


def _finding(rule, family, severity, title, detail, fix):
    return {"rule": rule, "family": family, "severity": severity, "title": title, "detail": detail, "fix": fix}


def _is_true(v):
    return str(v).strip().lower() in ("1", "true", "yes")


def rules_cloud(ctx):
    out = []
    cron = cron_stats(ctx["cron"]) if ctx["scheduled"] and ctx["cron"] else None
    if cron and (cron["runs_per_hour"] > 12 or cron["min_gap_minutes"] < 5):
        out.append(_finding("C001", "cloud", "high", "Frequência do cron acima do limite do Cloud",
                            "cron '%s': %d execuções por hora, intervalo mínimo de %d min (limite: 12 por hora e 5 min)."
                            % (ctx["cron"], cron["runs_per_hour"], cron["min_gap_minutes"]),
                            "Espaçar o agendamento para no mínimo 5 minutos."))
    if ctx["earliest"].lower().startswith("rt") or ctx["latest"].lower().startswith("rt"):
        out.append(_finding("C002", "cloud", "high", "Busca em tempo real",
                            "dispatch.earliest_time='%s', dispatch.latest_time='%s'." % (ctx["earliest"], ctx["latest"]),
                            "Trocar por busca agendada com janela relativa (ex.: -5m a now)."))
    if ctx["scheduled"] and (not ctx["earliest"] or not ctx["latest"]):
        out.append(_finding("C003", "cloud", "high", "Falta dispatch.earliest_time ou dispatch.latest_time",
                            "earliest='%s', latest='%s'." % (ctx["earliest"], ctx["latest"]),
                            "Definir os dois, por exemplo -15m e now."))
    for p in ctx["pipelines"]:
        if any(c == "tscollect" for c, _ in _segments(p)):
            out.append(_finding("C004", "cloud", "high", "Uso de tscollect", "A SPL chama tscollect.",
                                "Remover; o Cloud rejeita tscollect em busca agendada."))
            break
    for p in ctx["pipelines"]:
        if re.search(r"\bindex\s*(?:=|!=)\s*\"?\*\"?(?![\w*])", strip_subsearches(p), re.I):
            out.append(_finding("C005", "cloud", "high", "index=* na busca", "A SPL usa index=*.",
                                "Listar os índices necessários (index=a OR index=b)."))
            break
    return out


_GENERATING = {"savedsearch", "loadjob", "tstats", "mstats", "mcatalog", "mpreview", "inputlookup", "inputcsv", "rest", "makeresults",
               "from", "datamodel", "pivot", "metadata", "dbinspect", "eventcount", "gentimes", "history", "multisearch", "union"}


def rules_performance(ctx):
    out, seen = [], set()

    def add(f):
        if f["rule"] not in seen:
            seen.add(f["rule"])
            out.append(f)

    for p in ctx["pipelines"]:
        segs = _segments(p)
        first = strip_subsearches(split_pipeline(p)[0]).strip()
        if (first and "`" not in first and command_name(first) not in _GENERATING
                and not re.search(r"\b(?:index|eventtype|tag|datamodel)\b", first, re.I)):
            add(_finding("P001", "performance", "medium", "Busca sem index", "O primeiro termo da busca não filtra index.",
                         "Começar com index=<nome> e sourcetype=<tipo>."))
        for cmd, seg in segs:
            wild = re.search(r"(?<![\w*])\*[\w.\-:/]+", seg) if cmd == "search" else None
            if wild:
                add(_finding("P002", "performance", "medium", "Curinga no início de um termo",
                             "Termo com * no começo: %s" % wild.group(0), "Usar prefixo fixo ou filtrar por campo indexado."))
            if cmd == "join":
                add(_finding("P003", "performance", "medium", "Uso de join", "A SPL usa join (limite de 50 000 linhas no subsearch).",
                             "Trocar por stats com by, lookup ou append + stats."))
            if cmd == "transaction":
                add(_finding("P004", "performance", "medium", "Uso de transaction", "A SPL usa transaction, que é cara e roda no search head.",
                             "Trocar por stats com by e min/max de _time quando possível."))
            if cmd in ("append", "appendcols", "map"):
                add(_finding("P005", "performance", "low", "Uso de %s" % cmd, "O comando %s roda uma segunda busca." % cmd,
                             "Avaliar multisearch, union ou uma busca única com stats."))
            if cmd == "sort" and re.match(r"\s*sort\s+(?!\d|limit\s*=)", seg, re.I):
                add(_finding("P006", "performance", "medium", "sort sem limite", "sort sem número corta em 10 000 resultados em silêncio.",
                             "Usar sort 0 -campo quando precisar de todos os resultados."))
            if cmd == "rest" and "splunk_server" not in seg.lower():
                add(_finding("P009", "performance", "low", "rest sem splunk_server", "A chamada rest consulta todos os nós.",
                             "Acrescentar splunk_server=local."))
    if ctx["earliest"].strip() == "0":
        add(_finding("P007", "performance", "high", "Janela de tempo 'all time'", "dispatch.earliest_time = 0.",
                     "Definir uma janela relativa menor."))
    return out


def _always_fires(ctx):
    segs = _segments(ctx["main"])
    for i, (cmd, seg) in enumerate(segs):
        if cmd in ("stats", "tstats") and re.search(r"\bcount\b", seg, re.I) and not re.search(r"\bby\b", seg, re.I):
            if not any(c in ("where", "search") for c, _ in segs[i + 1:]):
                return True
    return False


def rules_alert(ctx):
    out = []
    if ctx["scheduled"] and ctx["cron"] and cron_stats(ctx["cron"]) is None:
        out.append(_finding("Q008", "alert", "high", "Cron inválido", "cron_schedule '%s' não é um cron de 5 campos válido." % ctx["cron"],
                            "Corrigir a expressão; busca com cron inválido não executa."))
    for name in ctx["unresolved"]:
        out.append(_finding("Q007", "alert", "high", "Macro inexistente", "A macro `%s` não existe ou não está visível para este usuário." % name,
                            "Criar a macro, compartilhá-la com o app ou corrigir o nome."))
    if ctx["is_alert"] and ctx["scheduled"]:
        if not ctx["actions"] and not ctx["track"]:
            out.append(_finding("Q001", "alert", "medium", "Alerta sem ninguém a avisar",
                                "O alerta não tem ação e não registra em Triggered Alerts.", "Adicionar ação (e-mail, webhook) ou ligar o rastreamento."))
        if _always_fires(ctx) and ctx["comparator"] == "greater than" and ctx["threshold"] in ("0", "0.0"):
            out.append(_finding("Q003", "alert", "high", "Alerta que dispara sempre",
                                "stats count sem by sempre devolve uma linha, e a condição é 'maior que 0'.",
                                "Acrescentar '| where count>0' ou usar stats count by <campo>."))
        if ctx["actions"] and not ctx["suppress"]:
            out.append(_finding("Q004", "alert", "low", "Alerta sem throttle", "Sem alert.suppress, a ação repete a cada execução.",
                                "Ligar a supressão por campo com período adequado."))
    if ctx["scheduled"] and not ctx["description"].strip():
        out.append(_finding("Q006", "alert", "low", "Sem descrição", "A busca agendada não tem description.", "Descrever o objetivo e o dono."))
    cron = cron_stats(ctx["cron"]) if ctx["scheduled"] and ctx["cron"] else None
    win = window_seconds(ctx["earliest"], ctx["latest"])
    if cron and win is not None and 0 < win < cron["min_gap_minutes"] * 60:
        out.append(_finding("Q002", "alert", "high", "Janela menor que o intervalo do cron",
                            "A janela cobre %d min e o cron roda a cada %d min: sobram buracos sem busca." % (win // 60, cron["min_gap_minutes"]),
                            "Aumentar a janela para pelo menos o intervalo (ex.: -%dm)." % cron["min_gap_minutes"]))
    return out


_BY_FAMILY = {"cloud": rules_cloud, "performance": rules_performance, "alert": rules_alert}


def build_ctx(entry, macros):
    c, acl = entry.get("content", {}), entry.get("acl", {})
    raw = c.get("search", "") or ""
    ex = expand_macros(raw, macros)
    alert_type = str(c.get("alert_type", "always") or "always")
    return {
        "name": entry.get("name", ""), "app": acl.get("app", ""), "owner": acl.get("owner", ""), "sharing": acl.get("sharing", ""),
        "disabled": _is_true(c.get("disabled", "0")), "scheduled": _is_true(c.get("is_scheduled", "0")),
        "cron": (c.get("cron_schedule", "") or "").strip(), "raw": raw, "main": ex["spl"], "pipelines": all_pipelines(ex["spl"]),
        "unresolved": ex["unresolved"], "earliest": (c.get("dispatch.earliest_time", "") or "").strip(),
        "latest": (c.get("dispatch.latest_time", "") or "").strip(), "is_alert": alert_type != "always",
        "comparator": str(c.get("alert_comparator", "") or "").lower(), "threshold": str(c.get("alert_threshold", "") or "").strip(),
        "actions": (c.get("actions", "") or "").strip(), "suppress": _is_true(c.get("alert.suppress", "0")),
        "track": _is_true(c.get("alert.track", "0")), "description": c.get("description", "") or "",
    }


def lint(ctx, families=FAMILIES):
    out = []
    for fam in families:
        out += _BY_FAMILY[fam](ctx)
    return out


def score(findings):
    return max(0, 100 - sum(WEIGHT[f["severity"]] for f in findings))
