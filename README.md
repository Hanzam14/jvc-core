# JVC (Judicial Verification Core)

JVC helps developers and operators route AI coding agents to the right local project and enforce rules for checks, file writes, and Git operations.
From this checkout, run `pip install .`, then `jvc demo`. The demo uses temporary test projects.
Requires Python 3.10 or later and Git for the demo.

## Try project routing

```bash
jvc route "fix a button in demo-app" --registry examples/two-projects/PROJECT_ROUTES.md
```

Routing matches project aliases using word boundaries and rejects unknown or ambiguous requests. Execution contracts describe how work runs. Only the trusted host can run configured checks through `GovernedExecutor.run_declared_check` using a pinned manifest.

JVC keeps mediated operations within the project root. It checks that a file still matches the caller's expected hash before writing, backs up its contents, and records the transaction for recovery. Git operations include status, file-scoped diff, log, exact-file staging, owned commits, and branch operations. Project state, decisions, and checkpoints support resuming work.

## Documentation

- [Quickstart](docs/quickstart.md) and [glossary](docs/glossary.md)
- [Operator workflow and drift checks](docs/operator-workflow.md)
- [Architecture](ARCHITECTURE.md) and [configuration](docs/configuration.md)
- [Security policy and reporting](SECURITY.md), [security implementation](docs/security-model.md), and [operator capabilities](docs/capabilities.md)
- [Public API](docs/public-api.md) and [recovery](docs/recovery.md)
- [Packaging and releases](docs/releasing.md)

## License

Maintained by **hanzam14**. Licensed under the [Apache License 2.0](LICENSE). See the [license rationale](docs/licensing-review.md) and [provenance](docs/provenance.md).
