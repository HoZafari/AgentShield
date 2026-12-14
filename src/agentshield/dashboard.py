"""Generate a local static HTML report from the assurance JSON, with escaped text."""
from __future__ import annotations

import html
import json
from pathlib import Path


def render_report(report: dict) -> str:
    fields = ("scope", "negative_cases", "positive_cases", "unexpected_allows", "unexpected_denials")
    def esc(value):
        return html.escape(str(value), quote=True)
    stats = "".join(f"<tr><th>{esc(k)}</th><td>{esc(report.get(k, 'not reported'))}</td></tr>" for k in fields)
    cases = "".join("<tr>" + "".join(f"<td>{esc(row.get(k, ''))}</td>"
                    for k in ("case", "expected", "observed")) + "</tr>"
                    for row in report.get("cases", [])[:500])
    return ('<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            '<title>AgentShield assurance</title><style>body{font:16px system-ui;max-width:960px;margin:40px auto;padding:16px;color:#182433;background:#f7f9fc}h1{color:#154b57}table{width:100%;border-collapse:collapse;background:white;margin:20px 0}td,th{padding:10px;border-bottom:1px solid #d6e0e6;text-align:left}caption{text-align:left;font-weight:bold}</style>'
            '<h1>AgentShield assurance report</h1><p>Local synthetic evidence, not live monitoring or certification.</p>'
            f'<table><caption>Run metrics</caption>{stats}</table>'
            '<table><caption>Authorization cases</caption><tr><th>Case</th><th>Expected</th><th>Observed</th></tr>'
            f'{cases}</table></html>')


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.input.stat().st_size > 4_000_000:
        raise ValueError("report exceeds limit")
    report = json.loads(args.input.read_text(encoding="utf-8"))
    args.output.write_text(render_report(report), encoding="utf-8")


if __name__ == "__main__":
    main()
