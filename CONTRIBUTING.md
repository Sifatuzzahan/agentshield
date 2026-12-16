# Contributing

Thanks for helping make AI agents safer! Bug reports, new rules and documentation fixes are all welcome.

## Setup

```bash
git clone https://github.com/Sifatuzzahan/agentshield.git
cd agentshield
pip install -e ".[dev]"
pytest
```

## Adding a rule

1. Open `src/agentshield/rules.py`.
2. Add a function decorated with `@_rule(id, title, severity, description, fix)`. It receives a `Server` and returns a list of messages (or `(message, severity)` tuples).
3. Add tests in `tests/test_rules.py` - one case that must be flagged and one that must not.
4. Add the rule to the table in `README.md` (a test checks that every rule is documented).
5. Run `pytest` and open a pull request.

## Guidelines

- Keep the tool dependency-free and offline.
- Never print secrets: mask them with the helpers in `rules.py`.
- Prefer low false-positive rates. A noisy rule is worse than a missing one.
- Never put real credentials, even expired ones, into tests or examples.

## Code of conduct

Be kind and constructive. Harassment of any kind is not tolerated.
