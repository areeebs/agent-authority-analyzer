# Agent Authority Analyzer

Map delegated tool scopes and flag paths that exceed an agent's declared authority.

An offline policy graph checker for agent systems. It compares declared principal grants, tool identities, and per-call delegated scopes. It flags wildcard grants, unknown identities, undeclared tools, and calls that hand a tool more authority than the caller has. The analyzer never executes a tool.

The design is inspired by agentic-security research and keeps the core question narrow: what authority crosses each model-to-tool boundary? It does not infer authorization from natural-language tool descriptions.

## Install and run

Requires Python 3.11 or newer. The tool uses only the standard library.

~~~sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
authority-audit examples/input.json
~~~

Run the regression suite:

~~~sh
python -m unittest discover -s tests -v
~~~

## Design constraints

This project is a local, deterministic analysis component. It does not call a model, contact a provider, or make changes to external systems. Findings are evidence for review, not a guarantee that an application is safe.

## References

- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [OWASP GenAI LLM Top 10 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)

## License

MIT. See LICENSE.
