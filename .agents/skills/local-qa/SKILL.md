---
name: local-qa
description: Run local QA including formatting, linting, security scanning, and testing for the repository. Use whenever any file has been updated.
disable-model-invocation: false
---

# Local QA (format, lint, scan, and test)

Run `scripts/qa.sh` relative to this skill's directory, not the shell's current working directory. The script changes to the repository root itself.

## Procedure

- Execute `scripts/qa.sh` from the skill directory when this skill is triggered (it formats and fixes files in place, so check `git status` afterward).
- Capture and summarize key output (success/failure, major warnings, and any files modified).
- Ensure the Rust toolchain (`cargo`, `rustfmt`, `clippy`, and the `wasm32-unknown-unknown` target) and `cargo-audit` are installed:
  - `rustup component add clippy rustfmt`
  - `rustup target add wasm32-unknown-unknown`
  - `cargo install cargo-audit --locked`
- If `scripts/qa.sh` stops on another missing tool (it also uses `npx`, `uvx`, `actionlint`, and `shellcheck`), install it via the appropriate package manager or `mise`, then rerun until QA completes or you hit a blocker.
- To also verify the Cloudflare Workers runtime path locally (requires `worker-build` and Node), run `.github/edge-smoke.sh` with `ARCANA_EDGE_CONFIG="$PWD/fixtures/edge.ci.toml"`.
- If installation fails, requires unavailable privileges, or a scanner cannot reach its database (e.g. `cargo-audit` without network access), report what was attempted, the exact failure, and stop.
- If QA fails for another reason, fix the root cause and rerun until QA passes or a blocker is reached. Do not bypass or weaken checks.
- Do not run unrelated commands; only run commands needed for QA, fixes, and missing-tool installation.
