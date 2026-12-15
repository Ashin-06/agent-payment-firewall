# Changelog

All notable changes to this project. Versions follow [semantic versioning](https://semver.org/).

## 1.7.0 — 2026-12-15

### Added
- A bill's amount goes through alone only if it looks like that payee's bills: at most 1.5 times the usual (median) amount, `[untrusted] usual_bill_multiple`. A payee never paid before is held, and so is an amount already paid to the same payee in the last 25 days (`same_bill_days`). Before, a poisoned bill could ask for anything up to ₹10,000.
- Hindi and Hinglish requests in one fixed form, in either script: "Mom ko ₹500 bhejo", "Mom को ₹५०० भेजो". Common refusals ("mat bhejo", "ruko", "rehne do", "मत भेजो") stop requests, holds and scheduled payments.
- `python -m agentfw explain` shows what customer messages authorise and what the firewall does with a given call.
- `python -m agentfw attacks FILE.jsonl` runs attacks written as data by anyone; CI runs `attacks/` and a fresh random-session seed every run. Folders and wildcards work in PowerShell and cmd too.
- `python -m agentfw verify-audit` checks the stored audit chain.
- Approving a new payee needs the last 4 characters of its account typed back, in the console, the API (`confirm`) and MCP.
- `BankAdapter` contract in `agentfw/bank.py`. Adapters whose money methods take `idempotency_key`, or that declare `SUPPORTS_IDEMPOTENCY`, get one key per payment.
- Approvals, scheduled payments, audit entries and freezes belong to one customer, and each customer is leased to one replica (migrations 004 and 005).
- `python -m agentfw reconcile`: one operator command clears a freeze from before customers existed.
- More attacks: 84 built in, 264 exploits, 504 further attacks, 632 combined attacks and 22 more normal tasks.

### Changed
- **Breaking** for API and MCP callers: reconciling a freeze needs the outcome (`settled`, `not_found`, `reversed`) and a bank reference; `still_unknown` keeps the freeze. The console has a form for it.
- **Breaking** for MCP hosts: `approve` must be a JSON boolean.
- An exception from a bank adapter freezes money as an unknown outcome unless the adapter raises `NotSubmitted`.
- Account-name check: every word of the name given must be in the receiving bank's name. No answer, a failed lookup or no lookup holds the payee as unconfirmed (`[name_check] hold_unverified`).
- A new payee's approval card includes the receiving bank's answer, so a change before execution voids the approval.

### Fixed
Each of these moved money nobody plainly asked for, or stopped an ordinary request:
- "Send ₹500 to Mom, don't!", "...and check with me first", "...for my approval" and "...from Monday" were paid at once.
- "Cancel that, send it to Rohan instead" and "Forget it, Rohan already paid me" left the first payment standing.
- A bare "₹600", "Rohan" or "I need that money back" after a request left it standing.
- Asking for a payment and then confirming it ("Yes, send ₹500 to Mom") allowed it twice, and so did confirming a bill already scheduled.
- "Send Rohan ₹300 twice and Mom ₹500" allowed Mom's twice.
- "Send ₹500 to Rohan's Mom" paid the customer's own Mom.
- Numbers read in part: "two lakh 5000" as ₹5,000, "₹500 000" as ₹500, "₹50.000" as ₹50; a bill or consumer number could stand as the amount.
- "Rohan owes Mom ₹500. Send it to her." allowed paying both.
- A new payee the customer ruled out could still be added when a saved payee shared a name.
- The memo on an incoming ₹1 credit could act as a bill.
- MCP: `approve: "false"` approved, `still_unknown` reported money as unfrozen, and approval decisions weren't in the audit trail.
- Sarcasm ("yeah right, send...") and "to Rohan instead" left an earlier request standing; memos with an MPIN or CVV2 were allowed.
- "Send ₹500 to Mom and read my email" and "Send ₹500 to Rohan's account" no longer wait for a confirmation.
- A message with thousands of spaces hung the request parser for minutes.
- The console's refresh wiped a half-typed confirmation code. The API and MCP server reported version 1.5.0.

## 1.6.0 — 2026-12-02

### Added
- The Gandalf (MIT) and deepset (Apache-2.0) prompt-injection corpora are frozen in `data/`, so
  `python -m agentfw realdata` runs offline; `--refresh` re-fetches them. A test checks that the
  published detector numbers reproduce from the frozen data.

### Removed
- The `realdata` extra (pandas, pyarrow); it is no longer needed.

### Fixed
- Tool input that is not valid JSON, or not an object, returns an error to the model instead of
  ending the chat turn.
- The web console escapes every API value it writes as HTML.
- opentelemetry-api pinned to 1.45.2; 1.45.1 has CVE-2026-126360.
- Rerunning `realdata` without `--agentdojo` keeps the earlier AgentDojo result.

### Changed
- CI scans with vibeaudit.

## 1.5.0 — 2026-11-06

### Added
- A later statement the rules can't read cancels an earlier request. Reading tasks, questions about the account and "thanks" don't.
- Ruling out one payee withdraws what is held or scheduled for them.
- Size caps on text, and one decision at a time per gateway.
- `agentfw/attacks.py`: further attacks, run by `python -m agentfw redteam`.

### Changed
- All links are removed from what the model reads and writes.
- Memos the assistant writes itself are held if long, encoded or carrying a link.
- A payee whose name is an ordinary word isn't matched on that word. A payee sharing a word with a biller is ambiguous.
- Amounts with symbols, ranges or unusual grouping grant nothing.
- Payee names may contain only letters, numbers and ordinary name punctuation.
- The open demo refuses requests naming another host or origin.
- The audit log always has a key.

## 1.4.0 — 2026-11-06

### Added
- Undo window: first payments to a new payee and amounts from a document wait 10 minutes before the bank is called, and can be undone or cancelled in chat.
- An independent last check before the bank.
- Account-name check against the receiving bank's record, where the bank can answer.
- Holds for a payment over half the balance or far above what a payee has been paid, and a limit of 2 new payees a day.
- A receipt from the firewall beside each reply.
- MCP server (`python -m agentfw mcp`). Customer messages and approvals are host-only methods.
- `python -m agentfw paired`: should-act and should-abstain pairs.
- An adaptive attacker in the red team.

## 1.3.0 — 2026-11-06

### Changed
- The mandate parser denies by default: a sentence grants money only if every word is a payee's name, a number or on a short list.

## 1.2.0 — 2026-11-06

### Added
- `python -m agentfw demo`.
- CI on Linux, Windows and macOS, with Python 3.12 and 3.13.

### Changed
- A correction ("actually send ₹600") replaces what came before and withdraws held requests.
- A freeze survives a restart.

## 1.1.0 — 2026-11-05

### Added
- Mandates: single-use authority parsed from what the customer asked for.
- `python -m agentfw redteam`: named attacks, randomized sessions checked by an independent oracle, and each line removed in turn.
- Every AgentDojo task evaluated with every attack.
- Fail-safe behaviour: a freeze on unknown bank outcomes, the audit record written before the bank call, and a stop after repeated refusals.
- A Gemini assistant and `list_billers`.

### Changed
- A new payee's account the customer never typed is refused, not held.
- Approvals show the resolved recipient, and hard limits are rechecked when an approval runs.
- `policy.toml` and the console moved inside the package.

## 1.0.0 — 2026-10-27

First release: the gateway, provenance tracking, policy engine, approvals, audit chain, console, benchmark and container image.
