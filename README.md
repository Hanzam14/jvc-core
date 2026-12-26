# JVC (Judicial Verification Core)

JVC routes coding requests to local projects and guards file edits. If a file changes after an agent reads it, JVC rejects the stale edit.

## Run the demo

From the repository root, use Python 3.10+ in a virtual environment with Git on your PATH.

```bash
pip install .
jvc demo
```

Look for `Result: ALL 15 STEPS PASSED`. Steps 8–10 write a file, reject a stale edit and restore the original. The demo uses temporary Git repositories.

## Set up your project

After installation, run `jvc init` in your project folder. It creates [four starter files](docs/quickstart.md#set-up-your-own-project) for routing, agent instructions, context and handoff notes. Existing files stay untouched.

## Try project routing

```bash
jvc route "fix a button in demo-app" --registry examples/two-projects/PROJECT_ROUTES.md
```

Expect `ROUTED` and `project_id: demo-app`. The command shows the project’s startup files and checks without running them.

## Documentation

- [Quickstart](docs/quickstart.md) and [glossary](docs/glossary.md)
- [Operator workflow and drift checks](docs/operator-workflow.md)
- [Architecture](ARCHITECTURE.md) and [configuration](docs/configuration.md)
- [Security policy and reporting](SECURITY.md), [security implementation](docs/security-model.md), and [operator capabilities](docs/capabilities.md)
- [Public API](docs/public-api.md) and [recovery](docs/recovery.md)
- [Packaging and releases](docs/releasing.md)

## License

Maintained by **hanzam14**. Licensed under the [Apache License 2.0](LICENSE). See the [license rationale](docs/licensing-review.md) and [provenance](docs/provenance.md).
