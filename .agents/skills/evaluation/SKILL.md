---
name: evaluation
description: Use when measuring the gateway, running garak or writing results.
---

1. Build a labelled set of attack and normal prompts (e.g. deepset/prompt-injections). Keep a test split unused for tuning.
2. Report precision, recall, false positive rate, p50 and p95 added latency.
3. Compare: regex only, classifier only, both.
4. Run garak against the local gateway only.
5. Save real results to eval/results.md, including failures.
