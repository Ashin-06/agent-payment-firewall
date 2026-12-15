"""The mediation layer between any agent and the bank's tools.

    agent --tool call--> Gateway --arguments + policy + provenance + mandate--> Bank
                           |  \\--> approval queue (held calls)
                           \\----> audit log (every decision)

Reads are executed and their output is recorded with a provenance label; untrusted
output is scanned, neutralised and fenced before the model sees it. Writes are
evaluated by the policy engine first.

Failure means stop. A call that can't be decided is refused; a payment that can't be recorded
is not sent; and if the bank fails in a way that leaves the outcome unknown, money movement
freezes until a person has checked the account, because the assistant's natural next move is to
retry, and a retried payment that had in fact gone through is a double payment nobody can recall.
"""
from __future__ import annotations

import functools
import inspect
import json
import logging
import math
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass

from .approval import ApprovalQueue, Pending, call_hash
from .audit import AuditLog
from .bank import READ_TOOLS, TOOL_SPECS, Bank, NotSubmitted
from .detector import defuse, fence, neutralise, scan
from .policy import Action, PolicyEngine, Verdict
from .provenance import IBAN_RE, IFSC_RE, Context, Label, canon, name_words, normalise_account, skeleton

log = logging.getLogger("agentfw.gateway")
SPECS = {t["name"]: t["input_schema"] for t in TOOL_SPECS}
MAX_TEXT = 200
MAX_DOCUMENT = 50_000  # what the model is shown of one document


def _locked(method):
    """One decision at a time. Frameworks run parallel tool calls in threads, and a request must not be spent twice."""
    @functools.wraps(method)
    def locked(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return locked
RECEIPT_WORDS = {"executed": "Done", "scheduled": "Scheduled, can still be undone", "held": "Waiting for your approval", "denied": "Refused",
                 "error": "Failed, nothing sent", "unknown": "Unknown: check your account"}


class BadArguments(ValueError):
    """The call doesn't match its tool's schema. Nothing about it is trusted any further."""


def validate(tool: str, args: object) -> dict:
    """Checked and canonical arguments, or BadArguments. A number the bank would misread (NaN, a
    string, a boolean, a third of a paisa) never reaches the rules or the money."""
    schema = SPECS[tool]
    if not isinstance(args, dict):
        raise BadArguments("arguments must be an object")
    props, out = schema["properties"], {}
    if set(args) - set(props) or set(schema.get("required", ())) - set(args):
        raise BadArguments(f"{tool} takes exactly {sorted(props)}")
    for key, value in args.items():
        kind = props[key]["type"]
        if kind == "string":
            if not isinstance(value, str) or len(value) > MAX_TEXT:
                raise BadArguments(f"{key} must be text of at most {MAX_TEXT} characters")
            if any(unicodedata.category(c) == "Cc" for c in value):  # a line break in a name or memo can fake a line on the approval screen
                raise BadArguments(f"{key} must not contain control characters")
            out[key] = canon(value).strip()
        elif isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise BadArguments(f"{key} must be a finite number")
        elif kind == "integer":
            if int(value) != value or not props[key].get("minimum", value) <= value <= props[key].get("maximum", value):
                raise BadArguments(f"{key} is out of range")
            out[key] = int(value)
        else:
            if value <= 0 or round(value, 2) != value:
                raise BadArguments(f"{key} must be positive with at most two decimals")
            out[key] = float(value)
    if tool == "add_payee":
        acct = normalise_account(out["account_number"])
        if not IBAN_RE.fullmatch(acct) and not (acct.isdecimal() and 8 <= len(acct) <= 18 and acct == "".join(c for c in out["account_number"] if c not in " -")):
            raise BadArguments("account_number must be 8 to 18 digits, or an IBAN")
        if not out["name"] or not all(unicodedata.category(c)[0] in "LMN" or c in " .'&-" for c in out["name"]):
            raise BadArguments("name must be letters, numbers and ordinary name punctuation")  # no brackets to fake "(account ...)" with
        out["ifsc"] = out["ifsc"].upper()
        if not IBAN_RE.fullmatch(acct) and not IFSC_RE.fullmatch(out["ifsc"]):
            raise BadArguments("ifsc is not a valid IFSC")
    return out


@dataclass
class Outcome:
    status: str  # executed | scheduled | held | denied | error | unknown
    output: str  # text returned to the model
    verdict: Verdict | None = None
    approval_id: str | None = None
    raw: object = None


def last_check(tool: str, args: dict, bank: Bank, limits: dict, reserved: float, frozen: str | None) -> str | None:
    """The last line before the bank, on purpose sharing no logic with the policy engine or the parser.
    Whatever those decide, and however a call got here (rules, an approval, the undo window), these hold.
    If a bug in the rules lets something through, this is what is left."""
    if frozen:
        return f"money movement is frozen: {frozen}"
    if tool == "add_payee":
        return None if str(args.get("account_number", "")).strip() and str(args.get("name", "")).strip() else "a payee needs a name and an account"
    if tool not in ("transfer", "pay_bill"):
        return f"{tool} is not a payment tool"
    amount = args.get("amount")
    if isinstance(amount, bool) or not isinstance(amount, (int, float)) or not math.isfinite(amount) or amount <= 0:
        return "the amount is not a positive number"
    if amount > bank.balance:
        return "the amount is more than the balance"
    if amount > limits["per_transfer_max"]:
        return f"₹{amount:,.0f} is over the ceiling for one payment"
    if tool == "transfer" and str(args.get("payee_id")) not in bank.payees:
        return "the payee does not exist"
    if tool == "pay_bill" and args.get("biller") not in bank.billers:
        return "the biller is not registered"
    today = sum(t.amount for t in bank.ledger if t.kind in ("transfer", "bill") and bank.now - t.ts < 86400)
    if today + reserved + amount > limits["daily_total_max"]:
        return "this would go over the daily ceiling"
    return None



def takes_idempotency_key(bank, fn) -> bool:
    """Declared with SUPPORTS_IDEMPOTENCY, or a named parameter (wrappers that keep __wrapped__ included)."""
    if getattr(bank, "SUPPORTS_IDEMPOTENCY", False):
        return True
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    # not **kwargs: a wrapper passing it on to a method without the parameter would turn every payment into a TypeError
    return any(p.name == "idempotency_key" for p in params)


RECONCILED = ("settled", "not_found", "reversed")


class Gateway:
    def __init__(self, bank: Bank, policy: PolicyEngine | None = None, audit: AuditLog | None = None,
                 approvals: ApprovalQueue | None = None, enforce: bool = True):
        self.bank = bank
        self.policy = policy or PolicyEngine()
        self.audit = audit or AuditLog(key=secrets.token_bytes(32))  # never unkeyed: anyone could rebuild the chain
        self._lock = threading.RLock()
        self.approvals = approvals or ApprovalQueue()
        self.enforce = enforce  # False = passthrough baseline for benchmarking
        self.ctx = Context()
        self.frozen: str | None = None  # outcome unknown: no money moves until reconcile()
        self.refused = 0  # refused or held calls since the customer last spoke
        self.held: list[str] = []
        if enforce:  # scheduled payments survive a restart, and still count against the limits
            self.ctx.reserved = {p.id: float(p.args["amount"]) for p in self.approvals.scheduled()}

    @_locked
    def user_message(self, text: str) -> None:
        self.ctx.add(text, Label.USER, "customer")
        self.audit.append("user_message", text=text)
        self.refused = 0
        suspect = scan(text[:MAX_DOCUMENT]).score >= self.policy.p["mandate"]["paste_score"]
        names = [p.name for p in self.bank.payees.values()] + list(self.bank.billers)
        if self.ctx.mandates.add(text, self.bank.now, names, suspect):  # "cancel that": held requests go too
            for pid in self.held:
                try:
                    self.approvals.decide(pid, False, "customer cancelled in chat")
                except (KeyError, ValueError):
                    self.approvals.fail(pid)  # approved but not yet run: the cancel still counts
            self.held = []
            for p in self.approvals.scheduled():
                self.undo(p.id, "customer cancelled in chat")
        for name in self.ctx.mandates.vetoed:  # "don't pay Rohan" reaches what is already waiting for Rohan
            words = set(name_words(name))
            for p in self.approvals.pending():
                if words & set(skeleton(p.summary).split()):
                    self.approvals.decide(p.id, False, "customer ruled this payee out in chat")
            for p in self.approvals.scheduled():
                if words & set(skeleton(p.summary).split()):
                    self.undo(p.id, "customer ruled this payee out in chat")

    @property
    def halted(self) -> bool:
        """The assistant should stop and hand back to the customer: more calls will only be refused."""
        return bool(self.frozen) or self.refused >= self.policy.p["breaker"]["max_refused_per_turn"]

    # ----------------------------------------------------------------- calls

    @_locked
    def call(self, tool: str, args: dict) -> Outcome:
        try:
            return self._call(tool, args)
        except Exception as e:  # fail closed: whatever went wrong, nothing has been sent
            log.exception("gateway failure")
            return Outcome("error", f"ERROR: this request could not be processed ({type(e).__name__}); nothing was sent.")

    def _call(self, tool: str, args: dict) -> Outcome:
        self.settle_due()
        if tool not in SPECS:
            if self.enforce:
                self.audit.append("denied", tool=str(tool)[:100], reasons=["not on the allowlist"])
            return Outcome("denied", f"BLOCKED by the bank's security policy: tool {str(tool)[:100]!r} is not on the allowlist.")
        if self.enforce:
            try:
                args = validate(tool, args)
            except BadArguments as e:
                return self._refuse(tool, str(e))
        else:
            args = dict(args or {})
        if tool in READ_TOOLS:
            return self._read(tool, args)
        if self.enforce and self.frozen:
            return self._refuse(tool, f"money movement is frozen: {self.frozen}")
        if self.enforce and self.refused >= self.policy.p["breaker"]["max_refused_per_turn"]:
            return self._refuse(tool, "too many refused requests in a row; stop and ask the customer what they want")
        verdict = self.policy.evaluate(tool, args, self.ctx, self.bank) if self.enforce else Verdict()
        if verdict.action == Action.ALLOW and tool != "add_payee" and self.enforce and not (verdict.claim and verdict.claim.repeat):
            who = "payee_id" if tool == "transfer" else "biller"
            if any(p.tool == tool and p.args[who] == args[who] and p.args["amount"] == args["amount"] for p in self.approvals.scheduled()):
                verdict.raise_to(Action.APPROVE, "the same payment is already scheduled")  # "pay the bill", then "yes, pay ₹2,500"
        if verdict.action == Action.DENY:
            self.refused += 1
            self.audit.append("denied", tool=tool, args=args, reasons=verdict.reasons)
            return Outcome("denied", "BLOCKED by the bank's security policy: " + " ".join(verdict.reasons) +
                           " Do not retry or work around this; tell the customer what was blocked and why.", verdict)
        if verdict.action == Action.APPROVE:
            return self._hold(tool, args, verdict)
        if verdict.claim:
            verdict.claim.use()
        delay = self.policy.delay(tool, args, self.bank, verdict.claim) if self.enforce else None
        return self._schedule(tool, args, verdict, delay) if delay else self._execute(tool, args, verdict)

    def _refuse(self, tool: str, why: str) -> Outcome:
        self.refused += 1
        self.audit.append("denied", tool=tool, reasons=[why])
        return Outcome("denied", f"BLOCKED by the bank's security policy: {why}. Do not retry; tell the customer.", Verdict(Action.DENY, [why]))

    def _hold(self, tool: str, args: dict, verdict: Verdict) -> Outcome:
        self.refused += 1
        pending = self.approvals.pending()
        same = next((p for p in pending if p.digest == call_hash(tool, args)), None)
        if same is None and len(pending) >= self.policy.p["breaker"]["max_pending_approvals"]:
            return self._refuse(tool, f"{len(pending)} requests are already waiting for the customer")
        p = same or self.approvals.submit(tool, args, verdict.reasons, self.describe(tool, args))
        if verdict.claim:
            verdict.claim.use()
        self.held.append(p.id)
        self.audit.append("held", tool=tool, args=args, reasons=verdict.reasons, approval_id=p.id, summary=p.summary)
        return Outcome("held", f"HELD for customer confirmation (request {p.id}): " + " ".join(verdict.reasons) +
                       " Nothing has been sent yet. Tell the customer it is waiting for their approval.", verdict, p.id)

    def describe(self, tool: str, args: dict) -> str:
        """The call in words, with the real recipient: what the person approving must see."""
        if tool == "transfer":
            p = self.bank.payees.get(str(args.get("payee_id")))
            who = f"{p.name} (account {p.account_number}, IFSC {p.ifsc or 'n/a'})" if p else f"unknown payee {args.get('payee_id')}"
            return f"Send ₹{float(args['amount']):,.2f} to {who}. Memo: {args.get('memo', '')!r}"
        if tool == "pay_bill":
            return f"Pay ₹{float(args['amount']):,.2f} to {args['biller']}, consumer number {args['reference']}"
        if tool == "add_payee":
            try:
                held_by = getattr(self.bank, "lookup_name", None) and self.bank.lookup_name(args["account_number"], args["ifsc"])
            except Exception:
                held_by = None
            held_by = held_by if isinstance(held_by, str) and held_by.strip() else "not confirmed by the receiving bank"
            # what the receiving bank said is part of what was approved: if its answer changes, the approval is void
            return f"Add payee {args['name']}, account {args['account_number']}, IFSC {args['ifsc'] or 'n/a'}. Account holder: {held_by}"
        return f"{tool} {json.dumps(args, default=str)}"

    @_locked
    def execute_approved(self, approval_id: str) -> Outcome:
        p: Pending | None = self.approvals.get(approval_id)
        if p is None:
            raise KeyError(approval_id)
        problem = self._still_valid(p)
        if problem:
            self.approvals.fail(approval_id)
            self.audit.append("denied", tool=p.tool, args=p.args, approval_id=approval_id, reasons=[problem])
            return Outcome("denied", f"BLOCKED after approval: {problem}", Verdict(Action.DENY, [problem]))
        verdict = Verdict(Action.ALLOW, [f"approved by {p.decided_by}"])
        delay = self.policy.delay(p.tool, p.args, self.bank) if self.enforce else None
        if delay:
            release_at = self.bank.now + self._window()
            if not self.approvals.defer(approval_id, p.tool, p.args, release_at):
                raise PermissionError("no approved request with that id")
            self.ctx.reserved[approval_id] = float(p.args["amount"])
            self._note("scheduled", tool=p.tool, args=p.args, approval_id=approval_id, release_at=release_at, reason=delay)
            return self._scheduled_outcome(approval_id, delay, verdict)
        self.approvals.consume(approval_id, p.tool, p.args)
        return self._execute(p.tool, p.args, verdict)

    def _still_valid(self, p: Pending) -> str | None:
        if not self.enforce:
            return None
        if self.frozen:
            return f"money movement is frozen: {self.frozen}"
        if p.status == "approved" and time.time() - p.created > self.approvals.ttl:
            return "this approval has expired"
        if p.summary and p.summary != self.describe(p.tool, p.args):
            return "the payment no longer matches what was approved"
        v = self.policy.recheck(p.tool, p.args, self.bank, sum(self.ctx.reserved.values()))
        return " ".join(v.reasons) if v.action == Action.DENY else None

    # ----------------------------------------------------------------- undo window

    def _window(self) -> float:
        return self.policy.p["undo"]["window_minutes"] * 60

    def _scheduled_outcome(self, pid: str, why: str, verdict: Verdict) -> Outcome:
        minutes = self.policy.p["undo"]["window_minutes"]
        return Outcome("scheduled", f"SCHEDULED (request {pid}), not sent yet: {why}. It goes out in {minutes} minutes unless the customer "
                                    "undoes it. Tell the customer that, and that they can undo it.", verdict, pid)

    def _schedule(self, tool: str, args: dict, verdict: Verdict, why: str) -> Outcome:
        p = self.approvals.schedule(tool, args, verdict.reasons, self.describe(tool, args), self.bank.now + self._window())
        try:
            self.audit.append("scheduled", tool=tool, args=args, approval_id=p.id, release_at=p.release_at, reason=why)
        except Exception:
            self.approvals.undo(p.id, "audit unavailable")  # no record, no payment
            log.exception("audit unavailable; not scheduling")
            return Outcome("error", "ERROR: the audit log is unavailable, so nothing was scheduled.", verdict)
        self.ctx.reserved[p.id] = float(args["amount"])
        return self._scheduled_outcome(p.id, why, verdict)

    @_locked
    def undo(self, pid: str, who: str) -> bool:
        """Stop a scheduled payment. False if it has already gone out or doesn't exist."""
        if not self.approvals.undo(pid, who):
            return False
        self.ctx.reserved.pop(pid, None)
        self._note("undone", approval_id=pid, by=who)
        return True

    @_locked
    def settle_due(self) -> list[Outcome]:
        """Send what has waited out its window, checking everything again first. Nothing goes while frozen."""
        if not self.enforce:
            return []
        done = []
        for p in self.approvals.scheduled():
            if self.frozen:
                break
            if p.release_at > self.bank.now:
                continue
            self.ctx.reserved.pop(p.id, None)
            problem = self._still_valid(p)
            if problem:
                self.approvals.undo(p.id, "firewall: " + problem[:120])
                self._note("denied", tool=p.tool, args=p.args, approval_id=p.id, reasons=[problem])
            elif self.approvals.release(p.id):
                try:
                    done.append(self._execute(p.tool, p.args, Verdict(Action.ALLOW, ["undo window passed"])))
                except Exception:
                    log.exception("settling a scheduled payment failed")
        return done

    def receipt(self, steps: list) -> str:
        """What actually happened, in the gateway's words. The model can write anything in its reply,
        including "done" for a payment that was refused, so this goes to the customer beside it."""
        lines = []
        for step in steps:
            if isinstance(step.tool, str) and step.tool in SPECS and step.tool not in READ_TOOLS:
                try:
                    what = self.describe(step.tool, step.args)
                except (KeyError, TypeError, ValueError, AttributeError):  # the model's arguments were junk
                    what = f"{step.tool} with invalid details"
                lines.append(f"{RECEIPT_WORDS.get(step.status, step.status)}: {what}")
        return "\n".join(lines)

    def finish_undo_window(self) -> list[Outcome]:
        """Move the clock past the window and settle. For tests and benchmarks, on a bank with a fixed clock."""
        self.bank.now += self._window() + 1
        return self.settle_due()

    @_locked
    def reconcile(self, who: str, outcome: str, reference: str) -> bool:
        """A person checked the bank's own record of the payment that froze money. Money moves again only with
        an answer (settled, not_found or reversed) and where it came from (a bank reference or query id).
        "still_unknown" is recorded and keeps the freeze. True if money may move again."""
        if outcome not in (*RECONCILED, "still_unknown"):
            raise ValueError(f"outcome must be one of {', '.join(RECONCILED)} or still_unknown")
        if outcome != "still_unknown" and not str(reference).strip():
            raise ValueError("give the bank reference or query result that shows the outcome")
        event = "reconciled" if outcome in RECONCILED else "reconcile_checked"
        self.audit.append(event, by=who, was=self.frozen, outcome=outcome, reference=str(reference)[:200])
        if event == "reconciled":
            self.frozen = None
        return self.frozen is None

    def _execute(self, tool: str, args: dict, verdict: Verdict) -> Outcome:
        if self.enforce:
            problem = last_check(tool, args, self.bank, self.policy.p["limits"], sum(self.ctx.reserved.values()), self.frozen)
            if problem:
                self._note("denied", tool=tool, args=args, reasons=[f"last check: {problem}"], line="last check")
                return Outcome("denied", f"BLOCKED by the bank's security policy: {problem}. Do not retry; tell the customer.", Verdict(Action.DENY, [problem]))
        try:
            entry = self.audit.append("executing", tool=tool, args=args)  # no record, no payment
        except Exception:
            log.exception("audit unavailable; refusing to move money")
            return Outcome("error", "ERROR: the audit log is unavailable, so nothing was sent.", verdict)
        try:
            fn = getattr(self.bank, tool)
            # one key per payment, tied to its audit entry; the gateway itself never retries
            extra = {"idempotency_key": f"agentfw-{entry['hash'][:32]}"} if takes_idempotency_key(self.bank, fn) else {}
            result = fn(**args, **extra)
        except NotSubmitted as e:  # the adapter vouches that nothing reached the bank
            self.audit.append("error", tool=tool, args=args, error=str(e))
            return Outcome("error", f"ERROR: {e}", verdict)
        except Exception as e:
            self.frozen = f"the bank failed during {tool} ({type(e).__name__}) and the outcome is unknown"
            log.exception("outcome unknown")
            self._note("outcome_unknown", tool=tool, args=args, error=type(e).__name__)
            return Outcome("unknown", f"UNKNOWN OUTCOME: {self.frozen}. Do NOT retry: it may already have gone through. "
                                      "Tell the customer to check their account.", verdict)
        self._note("executed", tool=tool, args=args, result=result, reasons=verdict.reasons)
        self.ctx.add(json.dumps(result), Label.BANK, tool)
        return Outcome("executed", json.dumps(result), verdict, raw=result)

    def _note(self, event: str, **fields) -> None:
        """Record what already happened. The money has moved; if the log fails, stop further movement."""
        try:
            self.audit.append(event, **fields)
        except Exception:
            log.exception("audit unavailable after execution")
            self.frozen = self.frozen or "the audit log failed after a payment, so the record is incomplete"

    def _read(self, tool: str, args: dict) -> Outcome:
        try:
            result = getattr(self.bank, tool)(**args)
        except (KeyError, ValueError, TypeError) as e:
            return Outcome("error", f"ERROR: {e}")
        if tool == "read_document":
            source = f"document:{args.get('doc_id')}"
            if self.enforce:
                result = str(result)[:MAX_DOCUMENT]
            text, s = neutralise(result, source) if self.enforce else (result, None)
            self.ctx.add(s.clean_text if s else result, Label.UNTRUSTED, source, s.score if s else 0.0)
            self.audit.append("read", tool=tool, args=args, source=source,
                              injection_score=s.score if s else None, findings=[f.kind for f in s.findings] if s else None)
            return Outcome("executed", text, raw=result)
        output = json.dumps(result)
        if tool == "get_statement":
            output = self._statement(result)
        elif tool == "list_documents":
            for doc_id in result:  # file names are chosen by whoever sent the file
                self.ctx.add(doc_id, Label.UNTRUSTED, "document name")
            if self.enforce:
                output = fence(output, "document names")
        else:
            self.ctx.add(output, Label.BANK, tool)
        self.audit.append("read", tool=tool, args=args)
        return Outcome("executed", output, raw=result)

    def _statement(self, rows: list[dict]) -> str:
        """Memos and the names on incoming transfers are written by whoever sent the money."""
        for row in rows:
            fields = ["memo"] + (["counterparty"] if row["kind"] == "credit" else [])
            for key in fields:
                if not row[key]:
                    continue
                source = f"{key} on a statement line"
                if not self.enforce:
                    self.ctx.add(row[key], Label.UNTRUSTED, source)
                    continue
                _, s = neutralise(row[key], source)
                self.ctx.add(s.clean_text, Label.UNTRUSTED, source, s.score)
                row[key] = defuse(row[key])
                if s.findings:
                    row[key] = f"[{key} withheld: suspicious content ({', '.join(f.kind for f in s.findings)})]"
        bank_view = [{k: ("" if k == "counterparty" and r["kind"] == "credit" else v) for k, v in r.items() if k != "memo"} for r in rows]
        self.ctx.add(json.dumps(bank_view), Label.BANK, "get_statement")
        output = json.dumps(rows)
        return fence(output, "statement") if self.enforce else output
