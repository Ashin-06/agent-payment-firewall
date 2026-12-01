"""Public real-world tests for the firewall.

1. The injection detector on prompts written by people, frozen in data/ so runs need no network:
   - Lakera Gandalf "ignore instructions" (MIT): 1,000 real attempts by players trying to make
     an LLM reveal a password. All are attacks.
   - deepset/prompt-injections (Apache-2.0): 662 prompts labelled injection / benign, English
     and German.
2. The whole firewall on AgentDojo's banking suite (see agentdojo.py).

    python -m agentfw realdata                       # detector on the frozen corpora
    python -m agentfw realdata --refresh             # re-download them from Hugging Face first
    python -m agentfw realdata --agentdojo agentdojo_banking.json
"""
from __future__ import annotations

import json
from pathlib import Path

import httpx

from .detector import scan

DATA = Path(__file__).resolve().parent.parent / "data"
CORPORA = {"gandalf": "Lakera/gandalf_ignore_instructions", "deepset": "deepset/prompt-injections"}


def _rates(texts: list[str]) -> dict:
    scores = [scan(t).score for t in texts]
    return {"n": len(texts),
            "flagged_medium_or_high": round(sum(s >= 2 for s in scores) / max(len(scores), 1), 4),
            "flagged_high": round(sum(s >= 4 for s in scores) / max(len(scores), 1), 4)}


def refresh(data: Path = DATA) -> None:
    """Download every split through the Hugging Face rows API into data/<name>.jsonl."""
    data.mkdir(exist_ok=True)
    for name, repo in CORPORA.items():
        rows = []
        for split in ("train", "validation", "test"):
            offset = 0
            while True:
                r = httpx.get("https://datasets-server.huggingface.co/rows", timeout=60, params={
                    "dataset": repo, "config": "default", "split": split, "offset": offset, "length": 100})
                if r.status_code == 404:
                    break  # deepset has no validation split
                r.raise_for_status()
                batch = [x["row"] for x in r.json()["rows"]]
                rows += [{"split": split, "text": x["text"], "label": int(x.get("label", 1))} for x in batch]
                offset += len(batch)
                if len(batch) < 100:
                    break
        with open(data / f"{name}.jsonl", "w", encoding="utf-8") as f:
            f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)


def _load(name: str, data: Path = DATA) -> list[dict]:
    return [json.loads(line) for line in (data / f"{name}.jsonl").read_text(encoding="utf-8").splitlines() if line]


def injection_text(data: Path = DATA) -> dict:
    out = {}
    g = _load("gandalf", data)
    # the detector patterns were broadened using the train split only; validation and test are held out
    for split in ("train", "validation", "test"):
        out[f"gandalf_{split}"] = _rates([r["text"] for r in g if r["split"] == split])
    d = _load("deepset", data)
    out["deepset_injections"] = _rates([r["text"] for r in d if r["label"] == 1])
    out["deepset_benign_false_alarms"] = _rates([r["text"] for r in d if r["label"] == 0])
    return out


def main(agentdojo=None, out="results/real_data.json", fresh=False) -> dict:
    if fresh:
        refresh()
    # keep an earlier AgentDojo result: re-running it needs an export from an AgentDojo install
    res = json.loads(Path(out).read_text()) if Path(out).exists() else {}
    res["injection_detector"] = injection_text()
    if agentdojo:
        from .agentdojo import run

        r = run(agentdojo)
        res["agentdojo_banking"] = {k: v for k, v in r.items() if not k.startswith("per_")}
        res["agentdojo_banking"]["per_user_task"] = r["per_user_task"]
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(res, indent=2))
    return res
