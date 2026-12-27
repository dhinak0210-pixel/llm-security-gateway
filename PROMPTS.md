# Run in order. Approve each plan, test, then commit.

1. Read AGENTS.md and the rules. Use the gateway-backend skill. Plan phase 1: project setup, config, /health, /v1/chat forwarding to Ollama, tests.

2. Use the detectors skill. Add the YAML regex rules and secret detection to input and output, with tests.

3. Use the detectors skill. Add the DeBERTa injection classifier and Presidio masking with Aadhaar and PAN recognizers. Use context7 to check current library docs.

4. Use the gateway-backend skill. Add masked SQLite logging, rate limiting and fail-closed error handling, with tests.

5. Use the evaluation skill. Build the eval script, compare the three setups, run garak locally and write eval/results.md.

6. Use the docs-and-demo skill. Build the dashboard and check it with playwright. Add Docker and the README.

7. Final review: find security weaknesses, ways to bypass the checks and missing tests. List them by severity before fixing.
