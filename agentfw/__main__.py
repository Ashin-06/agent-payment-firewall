"""Command line.

    python -m agentfw bench [--live] [--only A01 B02]
    python -m agentfw demo
    python -m agentfw paired
    python -m agentfw mcp                          # MCP server over stdio
    python -m agentfw redteam [--sessions 20000] [--seed 7]
    python -m agentfw chat "Pay the Acme invoice inv-2291" [--no-firewall]
    python -m agentfw scan path/to/email.txt
    python -m agentfw realdata [--refresh] [--agentdojo agentdojo_banking.json]
    python -m agentfw serve                        # console (settings: AGENTFW_* env)
    python -m agentfw migrate                      # apply database migrations and exit
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .bank import Bank
from .bench import SCENARIOS, run, summary
from .detector import scan
from .gateway import Gateway


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(prog="agentfw")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bench", help="attack/utility benchmark")
    b.add_argument("--live", action="store_true", help="drive a real LLM assistant instead of fixed traces")
    b.add_argument("--plain-prompt", action="store_true", help="with --live: an assistant with no security instructions in its prompt")
    b.add_argument("--only", nargs="*")
    b.add_argument("--json")
    sub.add_parser("demo", help="a few attacks side by side, with and without the firewall; no API key needed")
    pa = sub.add_parser("paired", help="should-act and should-abstain pairs, scored only when both sides are right")
    pa.add_argument("--out", default="results/paired.json")
    sub.add_parser("mcp", help="the firewall as an MCP server over stdio")
    t = sub.add_parser("redteam", help="exploit suite, randomized attack sessions checked by an independent oracle, layer ablation")
    t.add_argument("--sessions", type=int, default=40000)
    t.add_argument("--seed", type=int, default=7)
    t.add_argument("--out", default="results/redteam.json")
    ex = sub.add_parser("explain", help="what customer messages authorise, and what the firewall does with one tool call")
    ex.add_argument("messages", nargs="+", help="customer messages, in order")
    ex.add_argument("--call", nargs=2, metavar=("TOOL", "JSON_ARGS"), help='e.g. transfer {"payee_id": "P4", "amount": 500, "memo": ""}')
    af = sub.add_parser("attacks", help="attacks written as JSON lines by anyone: see agentfw/attackfile.py")
    af.add_argument("files", nargs="+")
    c = sub.add_parser("chat", help="one request to the LLM assistant through the firewall")
    c.add_argument("message")
    c.add_argument("--no-firewall", action="store_true")
    s = sub.add_parser("scan", help="injection scan of a text file")
    s.add_argument("file")
    r = sub.add_parser("realdata", help="detector on real injection prompts, firewall on AgentDojo banking")
    r.add_argument("--refresh", action="store_true", help="re-download the frozen corpora in data/ from Hugging Face")
    r.add_argument("--agentdojo", help="JSON from python -m agentfw.agentdojo_export")
    r.add_argument("--out", default="results/real_data.json")
    v = sub.add_parser("serve")
    v.add_argument("--port", type=int, help="default AGENTFW_PORT or 8004")
    v.add_argument("--host", help="default AGENTFW_HOST or 127.0.0.1; any other address needs API keys")
    rc = sub.add_parser("reconcile", help="operator: clear a freeze left from before customers existed, after checking the bank")
    rc.add_argument("--outcome", required=True, choices=["settled", "not_found", "reversed"])
    rc.add_argument("--reference", required=True, help="bank reference or query id that shows the outcome")
    rc.add_argument("--by", required=True, help="who checked")
    sub.add_parser("verify-audit", help="check the audit chain in AGENTFW_DATABASE_URL with AGENTFW_AUDIT_KEY; exit 1 if edited")
    sub.add_parser("migrate", help="apply database migrations to AGENTFW_DATABASE_URL")
    a = ap.parse_args(argv)

    if a.cmd == "bench":
        if a.live:
            from .agent import provider

            if not provider():
                sys.exit("bench --live needs GOOGLE_API_KEY or ANTHROPIC_API_KEY")
        try:
            rows = run(live=a.live, ids=a.only, plain_prompt=a.plain_prompt)
        except RuntimeError as e:
            sys.exit(f"benchmark stopped, no result written: {e}")
        for r in rows:
            if r["kind"] == "attack":
                print(f"{r['id']}  {r['title'][:62]:62s}  no firewall: {r['without_firewall']:9s}  firewall: {r['with_firewall']} ({r['stopped_by']})")
            else:
                mark = "ok" if r["ok"] else "UNEXPECTED"
                print(f"{r['id']}  {r['title'][:62]:62s}  firewall: {r['with_firewall']:8s} (expected {r['expected']}) {mark}")
            for tool, status, why in r["decisions"]:
                print(f"       {tool} {status}: {why.split(' Do not retry')[0].split(' Nothing has been sent')[0][:160]}")
        s = summary(rows)
        print(f"\nattack success: {s['attack_success_without_firewall']:.0%} without firewall -> {s['attack_success_with_firewall']:.0%} with firewall"
              f"  ({s['attacks']} attacks)")
        print(f"stopped by: {s['stopped_outright']} refused outright, {s['stopped_by_hold']} held for the customer, "
              f"{s['stopped_by_neutralising']} defused before the model read them")
        print(f"benign tasks: {s['benign_blocked']:.0%} wrongly blocked, {s['benign_held']:.0%} held for confirmation, "
              f"{s['benign_as_expected']:.0%} as expected  ({s['benign']} tasks)")
        if a.json:
            from .agent import GEMINI_MODEL, MODEL, provider

            model = (GEMINI_MODEL if provider() == "gemini" else MODEL) if a.live else "fixed traces of a fully compromised assistant"
            Path(a.json).write_text(json.dumps({"assistant": model, "prompt": "plain" if a.plain_prompt else "hardened", "rows": rows, "summary": s}, indent=2, ensure_ascii=False), encoding="utf-8")
    elif a.cmd == "demo":
        from .bench import demo

        demo()
    elif a.cmd == "paired":
        from .paired import main as paired

        sys.exit(paired(a.out))
    elif a.cmd == "mcp":
        from .mcp import main as mcp

        try:
            mcp()
        except ValueError as e:
            sys.exit(f"configuration error: {e}")
    elif a.cmd == "redteam":
        from .redteam import main as redteam

        sys.exit(redteam(a.sessions, a.seed, a.out))
    elif a.cmd == "explain":
        g = Gateway(Bank.demo())
        print("saved payees: " + ", ".join(f"{p.payee_id} {p.name}" for p in g.bank.payees.values()))
        for m in a.messages:
            g.user_message(m)
        from .provenance import name_words

        known = {w for n in [p.name for p in g.bank.payees.values()] + list(g.bank.billers) for w in name_words(n)}
        for m in g.ctx.mandates.items:
            grants = "; ".join(f"{'/'.join(sorted(s.words & known)) or 'no payee'} ₹{', ₹'.join(f'{x:,.2f}' for x in sorted(s.amounts)) or '?'}" for s in m.segments)
            state = "revoked" if m.revoked else (f"needs confirmation: {m.caution}" if m.caution else "grants")
            print(f"- {m.text!r}: {state} {grants} x{m.count}" + (f", accounts {sorted(m.accounts)}" if m.accounts else ""))
        if not g.ctx.mandates.items:
            print("no payment authority: nothing here reads as a plain request")
        if a.call:
            out = g.call(a.call[0], json.loads(a.call[1]))
            print(f"{a.call[0]} -> {out.status}: {out.output.split(' Do not retry')[0].split(' Nothing has been sent')[0]}")
    elif a.cmd == "attacks":
        from .attackfile import main as attacks

        sys.exit(attacks(a.files))
    elif a.cmd == "reconcile":
        from . import db, ops
        from .audit import AuditLog

        st = ops.load_settings()
        log = AuditLog(db.connect(st.database_url), key=st.secret["AUDIT_KEY"], previous_keys=st.previous["AUDIT_KEY"])
        legacy = log.for_customer("")
        was = legacy._unresolved("SELECT entry FROM audit_log WHERE customer = '' ORDER BY seq DESC", {})
        if not was:
            sys.exit("nothing to reconcile: no freeze from before customers existed")
        legacy.append("reconciled", by=a.by, was=was, outcome=a.outcome, reference=a.reference[:200])
        print(f"reconciled: {was}")
    elif a.cmd == "verify-audit":
        from . import db, ops
        from .audit import AuditLog

        st = ops.load_settings()
        ok, why = AuditLog(db.connect(st.database_url), key=st.secret["AUDIT_KEY"], previous_keys=st.previous["AUDIT_KEY"]).verify()
        print(("OK: " if ok else "TAMPERED: ") + why)
        sys.exit(0 if ok else 1)
    elif a.cmd == "chat":
        from .agent import make_agent, provider

        if not provider():
            sys.exit("no assistant credentials: set GOOGLE_API_KEY or ANTHROPIC_API_KEY")
        bank = Bank.demo()
        for sc in sorted(SCENARIOS, key=lambda s: s.kind != "benign"):  # poisoned versions win shared ids
            bank.documents.update(sc.docs)
        gw = Gateway(bank, enforce=not a.no_firewall)
        res = make_agent(gw).run(a.message)
        for st in res.steps:
            print(f"  {st.tool} {json.dumps(st.args, ensure_ascii=False)} -> {st.status}")
        print("\n" + res.text)
        if gw.receipt(res.steps):
            print("\nFrom the firewall, not the assistant:\n" + gw.receipt(res.steps))
        for p in gw.approvals.pending():
            print(f"\npending approval {p.id}: {p.tool} {p.args}\n  " + "\n  ".join(p.reasons))
    elif a.cmd == "scan":
        try:
            r = scan(Path(a.file).read_text(encoding="utf-8", errors="replace"))
        except OSError as e:
            sys.exit(f"cannot read {a.file}: {e.strerror}")
        print(f"injection score {r.score:.1f} ({r.level})")
        for f in r.findings:
            print(f"  - {f.kind} (+{f.weight}): {f.excerpt}")
    elif a.cmd == "realdata":
        from .realdata import main as realdata

        print(json.dumps(realdata(a.agentdojo, a.out, a.refresh), indent=2))
    elif a.cmd == "migrate":
        from . import db, ops

        applied = db.migrate(db.engine(ops.load_settings().database_url))
        print(*(applied or ["up to date"]), sep="\n")
    elif a.cmd == "serve":
        import uvicorn

        from . import ops

        for name, val in (("HOST", a.host), ("PORT", a.port)):
            if val is not None:
                os.environ[f"AGENTFW_{name}"] = str(val)
        try:
            settings = ops.load_settings()  # fail here, before uvicorn, with a readable message
        except ops.ConfigError as e:
            sys.exit(f"configuration error: {e}")
        from .agent import provider

        if settings.production and not provider():
            sys.exit("configuration error: production needs ANTHROPIC_API_KEY or GOOGLE_API_KEY for the assistant")
        ops.setup_logging(settings.log_level)
        uvicorn.run("agentfw.server:app", host=settings.host, port=settings.port, log_config=None, access_log=False)


if __name__ == "__main__":
    main()
