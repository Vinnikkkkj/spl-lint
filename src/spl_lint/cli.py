import argparse
import json

from . import rules


def _load(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data["entry"] if isinstance(data, dict) else data


def main(argv=None):
    p = argparse.ArgumentParser(prog="spl-lint", description="Linter de SPL para buscas salvas e alertas do Splunk.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--spl", help="uma busca SPL avulsa")
    src.add_argument("--saved-searches", help="JSON de /servicesNS/-/-/saved/searches?output_mode=json&count=0")
    p.add_argument("--macros", help="JSON de /servicesNS/-/-/configs/conf-macros?output_mode=json&count=0")
    p.add_argument("--min-severity", choices=("low", "medium", "high"), default="low")
    a = p.parse_args(argv)

    macros = rules.build_macros(_load(a.macros)) if a.macros else {}
    entries = [{"name": "spl", "content": {"search": a.spl}, "acl": {}}] if a.spl else _load(a.saved_searches)
    level = rules.SEVERITY_LEVEL[a.min_severity]

    exit_code = 0
    for entry in entries:
        ctx = rules.build_ctx(entry, macros)
        found = [f for f in rules.lint(ctx) if rules.SEVERITY_LEVEL[f["severity"]] >= level]
        print("%s  nota %d/100" % (ctx["name"], rules.score(found)))
        for f in found:
            print("  [%s] %s %s: %s" % (f["severity"], f["rule"], f["title"], f["detail"]))
            print("        correção: %s" % f["fix"])
        if any(f["severity"] == "high" for f in found):
            exit_code = 1
    return exit_code
