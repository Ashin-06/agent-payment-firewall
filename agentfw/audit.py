"""Tamper-evident audit log in the database: every entry carries the hash of the one
before it, and an HMAC (AGENTFW_AUDIT_KEY) so an attacker with database access cannot
rebuild the chain. Editing, deleting or reordering an entry breaks verification."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import threading
import time

from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from . import db
from .ops import DECISIONS


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


class AuditLog:
    GENESIS = "0" * 64

    def __init__(self, engine: Engine | None = None, key: bytes | None = None, previous_keys: tuple[bytes, ...] = ()):
        self.db = engine or db.connect("sqlite://")
        self.keys = [key] if key else []
        self.keys += list(previous_keys)  # entries written before a rotation still verify
        self._lock = threading.Lock()
        self.customer: str | None = None  # None: the whole log (operators, the auditor)

    def for_customer(self, customer: str) -> AuditLog:
        """The same chain, but writes are tagged with `customer` and reads see only theirs."""
        log = copy.copy(self)  # shares the lock, so appends stay serialised
        log.customer = customer
        return log

    def _digest(self, body: dict, key: bytes | None) -> str:
        data = _canon(body)
        return hmac.new(key, data, hashlib.sha256).hexdigest() if key else hashlib.sha256(data).hexdigest()

    def append(self, event: str, **fields) -> dict:
        DECISIONS.labels(decision=event).inc()
        for attempt in range(3):
            try:
                with self._lock, self.db.begin() as c:
                    last = c.execute(text("SELECT seq, entry FROM audit_log ORDER BY seq DESC LIMIT 1")).first()
                    seq, prev = (last[0] + 1, json.loads(last[1])["hash"]) if last else (0, self.GENESIS)
                    tag = {"customer": self.customer} if self.customer else {}  # inside the HMAC, so it can't be moved
                    body = json.loads(_canon({"seq": seq, "ts": time.time(), "event": event, "prev": prev, **tag, **fields}))
                    entry = {**body, "hash": self._digest(body, self.keys[0] if self.keys else None)}
                    c.execute(text("INSERT INTO audit_log (seq, entry, customer) VALUES (:s, :e, :c)"),
                              {"s": seq, "e": json.dumps(entry), "c": self.customer or ""})
                    return entry
            except IntegrityError:  # another replica appended first; chain onto its entry
                if attempt == 2:
                    raise
        raise AssertionError("unreachable")

    def tail(self, limit: int = 200) -> list[dict]:
        with self.db.connect() as c:
            sql = ("SELECT entry FROM audit_log ORDER BY seq DESC LIMIT :n" if self.customer is None else
                   "SELECT entry FROM audit_log WHERE customer = :c ORDER BY seq DESC LIMIT :n")
            rows = c.execute(text(sql),
                             {"n": limit, "c": self.customer}).all()
        return [json.loads(r[0]) for r in reversed(rows)]

    def unresolved(self) -> str | None:
        """Why money must stay frozen after a restart: an unknown outcome nobody has reconciled, or a
        payment that started and has no recorded end, because the process died in between.
        A customer's own entries are checked on their own; entries from before customers existed ('')
        are checked separately, so one operator reconcile (`python -m agentfw reconcile`) clears them for everyone."""
        if self.customer is None:
            return self._unresolved("SELECT entry FROM audit_log ORDER BY seq DESC", {})
        own = self._unresolved("SELECT entry FROM audit_log WHERE customer = :c ORDER BY seq DESC", {"c": self.customer})
        return own or self._unresolved("SELECT entry FROM audit_log WHERE customer = '' ORDER BY seq DESC", {})

    def _unresolved(self, sql: str, params: dict) -> str | None:
        ended = False
        with self.db.connect() as c:
            for (raw,) in c.execute(text(sql), params):
                event = json.loads(raw)["event"]
                if event == "reconciled":
                    return None
                if event == "outcome_unknown":
                    return "a payment's outcome was unknown before the restart and nobody has checked it"
                if event in ("executed", "error"):
                    ended = True
                elif event == "executing":
                    if not ended:
                        return "a payment started before the restart and has no recorded outcome"
                    ended = False
        return None

    def verify(self) -> tuple[bool, str]:
        """Walks the whole chain. Checkpoint signed heads once it grows past millions of rows."""
        prev, n = self.GENESIS, 0
        with self.db.connect() as c:
            for seq, raw, customer in c.execute(text("SELECT seq, entry, customer FROM audit_log ORDER BY seq")):
                e = json.loads(raw)
                body = {k: v for k, v in e.items() if k != "hash"}
                if seq != n or e.get("seq") != n:
                    return False, f"entry {n}: sequence number {e.get('seq')} out of order (deleted or inserted entry)"
                if e.get("prev") != prev:
                    return False, f"entry {n}: chain broken (previous hash mismatch)"
                if customer != e.get("customer", ""):
                    return False, f"entry {n}: moved to another customer"
                if not any(hmac.compare_digest(self._digest(body, k), str(e.get("hash"))) for k in (self.keys or [None])):
                    return False, f"entry {n}: contents were modified"
                prev, n = e["hash"], n + 1
        return True, f"{n} entries, chain intact"
