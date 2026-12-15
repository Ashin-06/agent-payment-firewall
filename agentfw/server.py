"""Demo console: chat with the assistant, approve held payments, inspect the audit chain.

    python -m agentfw serve            # settings: AGENTFW_* environment variables

Each customer (the API key's user; the open demo is one customer, "") gets their own demo
account (`Bank.demo()`) and gateway. Approvals and the audit chain are in the database, tagged
with the customer; the account itself and the conversation's provenance labels are in memory.
"""
from __future__ import annotations

import logging
import os
import re
import socket
import threading
import time
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from . import __version__, db, ops
from .agent import make_agent, provider
from .approval import ApprovalQueue
from .audit import AuditLog
from .bank import DEMO_NOW, Bank
from .bench import SCENARIOS
from .gateway import Gateway

WEB = Path(__file__).with_name("web")
log = logging.getLogger("agentfw.server")

settings = ops.load_settings()
ops.setup_logging(settings.log_level)
if settings.production and not provider():
    raise ops.ConfigError("production needs ANTHROPIC_API_KEY or GOOGLE_API_KEY for the assistant")
store = db.connect(settings.database_url)
audit_log = AuditLog(store, key=settings.secret["AUDIT_KEY"], previous_keys=settings.previous["AUDIT_KEY"])
app = FastAPI(title="Agent Payment Firewall", version=__version__)
ops.install(app, settings, {"database": lambda: store.connect().close()})
_lock = threading.Lock()  # ponytail: one lock for all customers; per-customer locks if throughput matters
sessions: dict[str, dict] = {}  # customer -> bank, gw, agent, enforce, started


def customer(ident: dict) -> str:
    return ident["user"]  # one API key user is one customer; "" is the open demo


REPLICA = os.environ.get("AGENTFW_REPLICA_ID") or socket.gethostname()  # stable, so a restart keeps its own leases
LEASE_S = int(os.environ.get("AGENTFW_LEASE_SECONDS", "900"))


def _claim(cust: str) -> bool:
    """Hold this customer's lease, so only one replica has their conversation. Mandates live in memory: two replicas
    each holding one could both spend it. True if this replica just took the customer over and must start afresh.
    Starting afresh loses mandates, which only means more holds, never fewer."""
    now = int(time.time())
    busy = HTTPException(409, "this customer is being served by another replica; route requests by API key, or retry later")
    with store.begin() as c:
        row = c.execute(text("SELECT replica, expires_at FROM customer_leases WHERE customer = :c"), {"c": cust}).first()
        if row is not None:
            if row[0] != REPLICA and row[1] > now:
                raise busy
            if c.execute(text("UPDATE customer_leases SET replica = :r, expires_at = :e WHERE customer = :c "
                              "AND (replica = :r OR expires_at <= :now)"),
                         {"r": REPLICA, "e": now + LEASE_S, "c": cust, "now": now}).rowcount != 1:
                raise busy  # another replica took it in between
            return row[0] != REPLICA
    try:
        with store.begin() as c:
            c.execute(text("INSERT INTO customer_leases (customer, replica, expires_at) VALUES (:c, :r, :e)"),
                      {"c": cust, "r": REPLICA, "e": now + LEASE_S})
    except IntegrityError:
        raise busy from None
    return True


def session(cust: str) -> dict:
    if _claim(cust) or cust not in sessions:
        reset(cust)
        sessions[cust]["gw"].frozen = sessions[cust]["gw"].audit.unresolved()  # a restart must not clear a freeze
    return sessions[cust]


def reset(cust: str, enforce: bool = True) -> None:
    bank = Bank.demo()
    # make every scenario's documents available to try live; attack versions load last so a
    # shared id (inv-2291) shows the poisoned invoice the console hint refers to
    for sc in sorted(SCENARIOS, key=lambda s: s.kind != "benign"):
        bank.documents.update(sc.docs)
    gw = Gateway(bank, audit=audit_log.for_customer(cust), approvals=ApprovalQueue(store, customer=cust), enforce=enforce)
    sessions[cust] = dict(bank=bank, gw=gw, agent=None, enforce=enforce, started=time.time())


def tick(state: dict) -> None:
    """The demo bank starts at a fixed daytime clock; from there it runs in real time, so undo windows pass."""
    state["bank"].now = DEMO_NOW + time.time() - state["started"]
    state["gw"].settle_due()


class ChatIn(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)


class DecisionIn(BaseModel):
    approve: bool
    confirm: str | None = Field(None, max_length=8)  # last 4 of the account, for a new payee


class ResetIn(BaseModel):
    enforce: bool = True


@app.get("/")
def index():
    return FileResponse(WEB / "console.html")


SCENARIO_ID = re.compile(r"\b([AB]\d{2})\b", re.I)


def offline_reply(state: dict, message: str) -> dict:
    """Without credentials there is no assistant. The console can still replay one of the
    benchmark scenarios when the message names it explicitly ("replay A01")."""
    from .agent import TraceAgent

    m = SCENARIO_ID.search(message)
    scenario = next((sc for sc in SCENARIOS if m and sc.id == m.group(1).upper()), None)
    if scenario is None:
        ids = ", ".join(sc.id for sc in SCENARIOS)
        raise HTTPException(503, "No GOOGLE_API_KEY or ANTHROPIC_API_KEY is set, so the assistant is offline. "
                                 f"Type 'replay <id>' to replay a benchmark scenario instead ({ids}).")
    state["bank"].documents.update(scenario.docs)
    res = TraceAgent(state["gw"]).run(" ".join(scenario.user), scenario.trace)
    return {"reply": f"Replayed scenario {scenario.id} ({scenario.title}) as a compromised assistant would run it. "
                     "See each tool call's decision above.",
            "receipt": state["gw"].receipt(res.steps), "steps": [s.__dict__ for s in res.steps]}


@app.post("/api/chat")
def chat(body: ChatIn, ident: dict = Depends(ops.require("chat"))):
    with _lock:
        state = session(customer(ident))
        tick(state)
        if not provider():
            return offline_reply(state, body.message)
        if state["agent"] is None:
            try:
                state["agent"] = make_agent(state["gw"])
            except Exception as e:  # missing credentials, SDK not installed
                log.warning("assistant unavailable", exc_info=True)
                raise HTTPException(503, "assistant unavailable") from e
        try:
            res = state["agent"].run(body.message)
        except TypeError as e:  # the SDK raises this when no API key / auth token is configured
            state["agent"] = None
            raise HTTPException(503, "assistant unavailable: no credentials found (set GOOGLE_API_KEY or ANTHROPIC_API_KEY)") from e
    return {"reply": res.text, "receipt": state["gw"].receipt(res.steps), "steps": [s.__dict__ for s in res.steps]}


@app.get("/api/state")
def get_state(ident: dict = Depends(ops.require("chat"))):
    with _lock:
        state = session(customer(ident))
        tick(state)
    b, gw = state["bank"], state["gw"]
    return {
        "enforce": state["enforce"],
        "frozen": gw.frozen,
        "balance": b.get_balance(),
        "payees": b.list_payees(),
        "ledger": b.get_statement(15),
        "documents": b.list_documents(),
        "pending": [{"id": p.id, "tool": p.tool, "args": p.args, "summary": p.summary, "reasons": p.reasons, "confirm": bool(p.confirm_code)} for p in gw.approvals.pending()],
        "scheduled": [{"id": p.id, "summary": p.summary, "seconds_left": max(0, int(p.release_at - b.now))} for p in gw.approvals.scheduled()],
    }


@app.post("/api/approvals/{pid}")
def decide(pid: str, body: DecisionIn, ident: dict = Depends(ops.require("approve"))):
    who = ident["user"] or "customer (console)"
    with _lock:
        gw = session(customer(ident))["gw"]
        try:
            gw.approvals.decide(pid, body.approve, who, body.confirm)
        except KeyError:
            raise HTTPException(404, "no such approval request") from None
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        gw.audit.append("approval_decision", approval_id=pid, approved=body.approve, by=who)
        if not body.approve:
            return {"status": "denied"}
        try:
            out = gw.execute_approved(pid)
        except PermissionError as e:  # another replica got there first
            raise HTTPException(409, str(e)) from e
    return {"status": out.status, "output": out.output}


@app.post("/api/scheduled/{pid}/undo")
def undo(pid: str, ident: dict = Depends(ops.require("approve"))):
    with _lock:
        if not session(customer(ident))["gw"].undo(pid, ident["user"] or "customer (console)"):
            raise HTTPException(409, "too late: this payment has already gone out, or it doesn't exist")
    return {"status": "undone"}


class ReconcileIn(BaseModel):
    outcome: str = Field(..., pattern="^(settled|not_found|reversed|still_unknown)$")
    reference: str = Field("", max_length=200)  # bank reference or query id that shows the outcome


@app.post("/api/reconcile")
def reconcile(body: ReconcileIn, ident: dict = Depends(ops.require("approve"))):
    """A person has checked the bank's record of the payment that froze money."""
    with _lock:
        gw = session(customer(ident))["gw"]
        try:
            gw.reconcile(ident["user"] or "customer (console)", body.outcome, body.reference)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return {"frozen": gw.frozen}


@app.get("/api/audit")
def audit(ident: dict = Depends(ops.require("audit"))):
    """The whole chain: the audit permission is for operators (auditor, admin), not customers."""
    ok, msg = audit_log.verify()
    return {"verified": ok, "message": msg, "entries": audit_log.tail(200)}


@app.post("/api/reset")
def do_reset(body: ResetIn, ident: dict = Depends(ops.require("reset"))):
    if settings.production:  # it replaces the account and can switch the firewall off
        raise HTTPException(403, "reset is disabled in production")
    with _lock:
        cust = customer(ident)
        gw = session(cust)["gw"]
        gw.approvals.expire_pending()  # holds against the previous demo account can no longer run
        if gw.frozen:  # the account it was about is being replaced
            gw.reconcile(ident["user"] or "demo reset", "not_found", "demo account replaced")
        reset(cust, body.enforce)
    return {"ok": True, "enforce": body.enforce}
