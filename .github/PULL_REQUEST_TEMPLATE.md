## Summary

<!-- Briefly describe your /registry specification, /library pack, or CLI/MCP change. -->

- **Linked Issue (optional):** <!-- e.g. Closes #123 -->

### Submission Type

- [ ] `/registry` formal specification (`registry/<slug>.json`)
- [ ] `/library` AI agent pack (`packs/<slug>/`)
- [ ] CLI / MCP / Schema / Governance / Documentation change

---

## `/registry` Submission Checklist *(check if adding or editing `registry/*.json`)*

- [ ] Pre-flight `vericrate check lean <repo-dir> --json` passed (`0 sorry`, standard axioms only, public OSI-approved license)
- [ ] Record file is named `registry/<slug>.json` matching `id`, with `kind: "registry"`, `track: "formal-spec"`, `payload.gated: false`, `permissions.secrets_access: false`, public `https://` `repository.url`, and immutable 40-hex `repository.commit_sha`
- [ ] Validated and canonically re-sealed via `vericrate registry seal registry/<slug>.json`

## `/library` Submission Checklist *(check if adding or editing `packs/*`)*

- [ ] Passed Tier 0 Safety Gate + Tier 1 deterministic self-tests and sealed via `vericrate check pack packs/<slug> --update-hash --json`
- [ ] Declared `permissions.secrets_access: false`, least-privilege permissions, `payload.gated: false`, and passing + failing fixtures under `examples/`

---

## Catalog Sync, Tests & Clean-Room Hygiene

- [ ] If `registry/` or `packs/` changed, verified `vericrate registry seal registry/<slug>.json --check` (or `vericrate check pack packs/<slug>`) and synced both fallback snapshots atomically via `vericrate build-catalog --root . --out tmp/ci-catalog --sync-fallbacks`
- [ ] Ran PR submission verifier (`PYTHONPATH=packages/cli python -m vericrate_cli.pr_verifier --repo-root . --changed-file <path>`) *(maintainers additionally run `scripts/vc_audit.py`)*
- [ ] Ran Python tests (`PYTHONPATH=packages/cli python -m unittest discover -s tests`) and Node tests (`node --test tests/test_mcp_server.mjs` and `node --test tests/test_agent_guard.mjs`)
- [ ] Confirmed zero credentials/secrets, zero gated payloads, no non-normative files added under `docs/` (`docs/CANONICALIZATION.md` only), and strictly factual claims with no implied institutional endorsement
