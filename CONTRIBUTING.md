# Contributing to JVC

```bash
git clone https://github.com/Hanzam14/jvc-core
cd jvc-core
pip install -e ".[dev]"
python -m pytest -q
```

Read [AGENTS.md](AGENTS.md) before making changes.

## Core Invariants to Preserve

1. **Determinism:** Routing decisions and policy validations must be deterministic and rule-based. Avoid introducing non-deterministic heuristics or generative LLM calls into the core policy layer.
2. **Fail-Closed Security:** Any missing, ambiguous, or tampered policy file, contract, or executable pin must immediately fail closed with a descriptive error.
3. **Durable Writes & Rollbacks:** Direct destructive writes are forbidden. All modifications must use lock-serialized preimage checks, safe temporary file creation, fsync, atomic replacement, and the write-ahead journal.
4. **Preimage Checks:** Every modification to an existing file must be validated against its caller-declared preimage hash inside the per-target interprocess lock.
5. **No Ambient Leaks:** The subprocess runner must maintain environment sanitization, stripping ambient API keys and Git variables.

Add tests for new invariants and boundary cases. Run the full suite before opening a focused pull request.
