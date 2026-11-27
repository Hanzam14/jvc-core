# Security Policy

## Reporting security issues

Report security issues and suspected boundary bypasses privately to maintainer **hanzam14** through [GitHub private vulnerability reporting](https://github.com/Hanzam14/jvc-core/security/advisories/new).

## Trust model

The trusted operator or host process controls the execution environment, routes, policies, pinned executable identities, and the 256-bit HMAC key. Keep the key outside every governed root. JVC refuses to initialize if its recovery store, capability trust store, or lock directory resolves inside any governed root.

Treat agent requests, natural-language input, and project files, scripts, and dependencies as lower trust. Agents can request operations through the CLI or `GovernedExecutor` within the configured project boundaries. Only the trusted host can run checks from a pinned manifest or sign operator capabilities. JVC mediates only operations through its governed interface. The operating system controls processes run directly outside JVC. Interprocess locks coordinate writers on the local host. Version 0.1.0 has no network interface.

## Secret path denylist

Where JVC validates an individual path, it checks the canonical project-relative path without regard to case. It denies these paths for every caller:

- Exact paths relative to the project root: `.claude/settings.local.json`, `.ssh/config`, `.ssh/authorized_keys`, `.ssh/id_rsa`, and `.ssh/id_ed25519`.
- Any path component equal to `.env`, `credential`, `credentials`, `secret`, `secrets`, `token`, `tokens`, `auth`, `id_rsa`, or `id_ed25519`. These names also match when followed by a dot and any extension.
- Any component with a final suffix of `.pem`, `.key`, `.ppk`, `.p12`, or `.pfx`, or containing `recoveryphrase` or `recoveryseed` with an optional hyphen, underscore, or space between the words.

The denylist checks names. It does not scan file contents, Git messages, or output for secret values.

## Protected paths and held projects

The default protected paths are `.git`, paths under `.git/`, `.continuity/`, `_config/`, `_promotions/`, and `contracts/` at the project root, plus any `.gitattributes` file. These Git attributes can select executable helpers. Ordinary governed operations using protected paths are denied. The host can authorize a governed file write with a signed capability. Writes to projects marked `held` also need operator authorization. The path rules are implemented in [boundaries.py](src/jvc/policy/boundaries.py).

## Single-use operator capabilities

JVC validates the HMAC-SHA256 signature, the proposed operation and payload, and expiration. It exclusively creates a record of the consumed nonce and flushes and syncs that file before permitting the action. A file persistence failure denies authorization. If file sync fails, JVC attempts to remove the incomplete record.

Single-use applies within one configured trust store on the local host. Separate or restored stores have independent records. Directory sync is best-effort. A power loss can lose the directory entry on filesystems without directory sync, even after the file contents were synced.

See [security implementation](docs/security-model.md) for path containment, write verification, recovery, and Git restrictions.
