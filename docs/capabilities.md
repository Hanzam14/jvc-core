# Operator Capabilities & Authorization

See [SECURITY.md](../SECURITY.md) for when operator authorization is required and how JVC enforces single-use capabilities.

## Proposal and authorization

1. **Proposal Creation:**
   When an agent requests a privileged write to a held project, the executor can create a pending proposal in `confirmations/pending/<confirmation_id>.json` (written atomically and durably):
   - Generates a unique 24-byte random `nonce`.
   - Records the exact target, payload SHA-256, and expiration timestamp (default: 300 seconds).

2. **Operator Signing:**
   The human operator or trusted host process signs the claims using the provisioned operator key:
   ```python
   token = sign_capability(claims, operator_secret)
   ```
   Use the host-only `generate_operator_key()` to provision a key file. Pass `forbidden_roots` to enforce safe placement. Provisioning refuses an existing file. Use `rotate_operator_key()` for atomic rotation. Check the `hardening_report` for `chmod` and Windows `icacls` results. A hardening failure warns and allows provisioning to finish. Verify restrictive permissions separately.

   To supply a key from the environment, use `load_operator_secret_from_env()`. The default variable is `JVC_OPERATOR_SECRET_HEX`. JVC validates the 64 hex characters and keeps the loaded key in memory.

3. **Submission**
   Return the signed token with the confirmation ID for the exact proposed write. JVC removes the pending proposal after successful consumption.
