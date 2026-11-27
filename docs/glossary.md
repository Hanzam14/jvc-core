# Glossary

- **Preimage** means the file contents before a write. JVC compares the current SHA-256 hash against the caller's expected preimage hash.
- **CAS** means compare-and-swap. JVC checks the expected hash and replaces the file while holding a lock shared across processes.
- **Write-ahead journal** means a record of the planned change saved before the file is replaced. JVC records progress so recovery can reconcile an interrupted write.
- **Fail-closed** means refusing an operation when a required check fails or cannot run.
- **Declared check** means a named preflight or verification command with a timeout and expected result. The trusted host runs it from a pinned manifest.
- **HELD** means a project whose route has lifecycle status `held`. Governed file writes require operator authorization.
- **Model-facing** describes the tools and API methods exposed to an AI agent. See the [public API](public-api.md).
