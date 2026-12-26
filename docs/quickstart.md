# Quickstart

Run these commands from the repository root with Python 3.10+, an active virtual environment and Git.

```bash
pip install .
jvc --version
jvc demo
```

The demo runs in temporary projects. A successful run ends with `Result: ALL 15 STEPS PASSED`.

## Check the bundled projects

```bash
jvc validate-routes --registry examples/two-projects/PROJECT_ROUTES.md
```

Expect `PASS: routes=2; aliases=6`. The [registry](../examples/two-projects/PROJECT_ROUTES.md) resolves project folders relative to its own location.

## Route a request

```bash
jvc route "fix a button in demo-app" --registry examples/two-projects/PROJECT_ROUTES.md
```

Look for `ROUTED`, `project_id: demo-app` and `runtime: python`. The CLI lists the preflight command without running it.

## See an ambiguous match

```bash
jvc route "app library" --registry examples/two-projects/PROJECT_ROUTES.md
```

Both projects match. JVC returns `AMBIGUOUS` and exits with code 2. Neither project’s execution contract is loaded.

## Set up your own project

After installing JVC, run these commands in your project folder.

```bash
jvc init
jvc validate-routes --registry PROJECT_ROUTES.md
```

JVC uses the folder name as the project ID. For a different ID, use `jvc init --name my-app` instead. If any of these files already exist, setup stops before writing.

| File | What goes here |
| --- | --- |
| `AGENTS.md` | Instructions for your coding agent |
| `CONTEXT.md` | Project purpose, key files and test commands |
| `HANDOFF.md` | Current work, last check and next step |
| `PROJECT_ROUTES.md` | The project ID and its folder |

Fill in `CONTEXT.md`, then try the route command printed by `jvc init`. No checks run automatically. See [Configuration](configuration.md) to add projects or define checks.
