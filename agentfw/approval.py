"""Human-in-the-loop approvals bound to the exact call.

An approval covers one specific tool call (tool name + canonical arguments). If the
agent later tries to execute something different - another amount, another payee -
the hash will not match and the approval is useless.

Approvals live in the database, so a held payment survives a restart and can be
approved on any replica. Every state change is a conditional UPDATE, so two replicas
cannot both approve, or both execute, the same request.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass, field

from sqlalchemy import text
from sqlalchemy.engine import Engine

from . import db

APPROVAL_TTL_S = 15 * 60


def call_hash(tool: str, args: dict) -> str:
    return hashlib.sha256(json.dumps({"tool": tool, "args": args}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass
class Pending:
    id: str
    tool: str
    args: dict
    reasons: list[str]
    digest: str
    created: float = field(default_factory=time.time)
    status: str = "pending"  # pending | approved | denied | executed | expired | scheduled | undone
    decided_by: str | None = None
    summary: str = ""  # what the approver is shown, with the real recipient
    release_at: float | None = None  # scheduled: when it goes out, in the bank's clock

    @property
    def confirm_code(self) -> str | None:
        """What the approver must type to approve, or None for a plain tap. A new payee is where a scam lands
        (the customer typing an account a fraudster gave them), so approving one means typing the last 4
        characters of the account number from the screen: a reflexive tap can't add an account."""
        if self.tool != "add_payee":
            return None
        return re.sub(r"[^0-9A-Za-z]", "", str(self.args.get("account_number", "")))[-4:].upper() or None


class ApprovalQueue:
    def __init__(self, engine: Engine | None = None, ttl: float = APPROVAL_TTL_S, customer: str = ""):
        self.db = engine or db.connect("sqlite://")
        self.ttl = ttl
        self.customer = customer  # every read and write is limited to this customer's rows

    def submit(self, tool: str, args: dict, reasons: list[str], summary: str = "") -> Pending:
        p = Pending(f"APR-{secrets.token_hex(4).upper()}", tool, dict(args), list(reasons), call_hash(tool, args), summary=summary)
        with self.db.begin() as c:
            c.execute(text("INSERT INTO approvals (id, tool, args, reasons, digest, created_at, status, summary, customer) "
                           "VALUES (:id, :tool, :args, :reasons, :digest, :created, 'pending', :summary, :cu)"),
                      {"id": p.id, "tool": tool, "args": json.dumps(p.args, default=str), "reasons": json.dumps(p.reasons),
                       "digest": p.digest, "created": int(p.created), "summary": summary, "cu": self.customer})
        return p

    def get(self, pid: str) -> Pending | None:
        with self.db.connect() as c:
            r = c.execute(text("SELECT id, tool, args, reasons, digest, created_at, status, decided_by, summary, release_at FROM approvals "
                               "WHERE id = :id AND customer = :cu"), {"id": pid, "cu": self.customer}).first()
        return None if r is None else Pending(r[0], r[1], json.loads(r[2]), json.loads(r[3]), r[4], float(r[5]), r[6], r[7], r[8] or "", r[9])

    def _update(self, sql: str, **params) -> bool:
        """Run one conditional UPDATE on this customer's row; True if it changed it (nobody got there first)."""
        with self.db.begin() as c:
            return c.execute(text(sql + " AND customer = :cu"), {**params, "cu": self.customer}).rowcount == 1

    def decide(self, pid: str, approve: bool, who: str, confirm: str | None = None) -> Pending:
        p = self.get(pid)
        if p is None:
            raise KeyError(pid)
        code = p.confirm_code
        if approve and code and str(confirm or "").strip().upper() != code:
            raise ValueError("to approve a new payee, type the last 4 characters of its account number")
        if p.status == "pending" and time.time() - p.created > self.ttl:
            self._update("UPDATE approvals SET status = 'expired' WHERE id = :id AND status = 'pending'", id=pid)
            raise ValueError(f"{pid} expired")
        if not self._update("UPDATE approvals SET status = :to, decided_by = :who WHERE id = :id AND status = 'pending'",
                            id=pid, to="approved" if approve else "denied", who=who):
            raise ValueError(f"{pid} is already {self.get(pid).status}")
        return self.get(pid)

    def consume(self, pid: str, tool: str, args: dict) -> Pending:
        """Mark an approved item executed; refuses if the call differs from what was approved."""
        if self._update("UPDATE approvals SET status = 'executed' WHERE id = :id AND status = 'approved' AND digest = :d",
                        id=pid, d=call_hash(tool, args)):
            return self.get(pid)
        p = self.get(pid)
        if p is None or p.status != "approved":
            raise PermissionError("no approved request with that id")
        raise PermissionError("call differs from what the customer approved")

    def schedule(self, tool: str, args: dict, reasons: list[str], summary: str, release_at: float) -> Pending:
        """A permitted call that waits out the undo window before the bank is called."""
        p = Pending(f"UND-{secrets.token_hex(4).upper()}", tool, dict(args), list(reasons), call_hash(tool, args), status="scheduled",
                    summary=summary, release_at=release_at)
        with self.db.begin() as c:
            c.execute(text("INSERT INTO approvals (id, tool, args, reasons, digest, created_at, status, summary, release_at, customer) "
                           "VALUES (:id, :tool, :args, :reasons, :digest, :created, 'scheduled', :summary, :release, :cu)"),
                      {"id": p.id, "tool": tool, "args": json.dumps(p.args, default=str), "reasons": json.dumps(p.reasons),
                       "digest": p.digest, "created": int(p.created), "summary": summary, "release": int(release_at), "cu": self.customer})
        return p

    def defer(self, pid: str, tool: str, args: dict, release_at: float) -> bool:
        """An approved call that still has to wait out the undo window."""
        return self._update("UPDATE approvals SET status = 'scheduled', release_at = :r WHERE id = :id AND status = 'approved' AND digest = :d",
                            id=pid, r=int(release_at), d=call_hash(tool, args))

    def scheduled(self) -> list[Pending]:
        with self.db.connect() as c:
            ids = [r[0] for r in c.execute(text("SELECT id FROM approvals WHERE status = 'scheduled' AND customer = :cu ORDER BY release_at, id"),
                                                {"cu": self.customer})]
        return [p for p in map(self.get, ids) if p]

    def undo(self, pid: str, who: str) -> bool:
        return self._update("UPDATE approvals SET status = 'undone', decided_by = :who WHERE id = :id AND status = 'scheduled'", id=pid, who=who)

    def release(self, pid: str) -> bool:
        """The window has passed. Conditional, so an undo and a release can't both win."""
        return self._update("UPDATE approvals SET status = 'executed' WHERE id = :id AND status = 'scheduled'", id=pid)

    def fail(self, pid: str) -> None:
        """An approved call that can no longer run (a limit was reached since it was held)."""
        self._update("UPDATE approvals SET status = 'denied' WHERE id = :id AND status = 'approved'", id=pid)

    def pending(self) -> list[Pending]:
        """Open requests. Lapsed ones aren't offered: nobody should see a button that can only fail."""
        with self.db.connect() as c:
            ids = [r[0] for r in c.execute(text("SELECT id FROM approvals WHERE status = 'pending' AND customer = :cu ORDER BY created_at, id"),
                                                {"cu": self.customer})]
        return [p for p in map(self.get, ids) if p and time.time() - p.created <= self.ttl]

    def expire_pending(self) -> None:
        """Retire every open request (the demo console's reset); nothing is deleted."""
        with self.db.begin() as c:
            c.execute(text("UPDATE approvals SET status = 'expired' WHERE status IN ('pending', 'scheduled') AND customer = :cu"),
                      {"cu": self.customer})
