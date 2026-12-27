---
name: detectors
description: Use when writing injection, secret or personal data detection.
---

1. Regex rules in a YAML file: injection phrases, API key formats.
2. DeBERTa classifier loaded once at startup; threshold in config.
3. Presidio masking, plus custom recognizers for Aadhaar and PAN.
4. Output check: secrets, personal data, and a canary string placed in the system prompt.
5. Treat documents and web text as untrusted input and scan them too.
6. Write tests with both attack and normal examples.
