# Frozen public corpora

Used by `python -m agentfw realdata`; refresh with `--refresh`. Each line is `{"split", "text", "label"}`
(label 1 = injection).

| File | Source | Licence |
|---|---|---|
| `gandalf.jsonl` | [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions), all splits | MIT |
| `deepset.jsonl` | [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections), train and test | Apache-2.0 |
