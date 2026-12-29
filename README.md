# Wireseal AI PR Review Action

Automated, **`$0.00` verified Pull Request code reviews** powered by [Wireseal](https://wireseal.dev) — with **RAM-only `:redact` secret scrubbing**, optional fail-closed **`:zdr` Zero-Data-Retention**, automatic `402`/`429` multi-provider failover (`wireseal/never-stop`), and **offline Ed25519 receipt verification** built directly into the action.

- **Zero runtime dependencies** (pure Node 24+ native `fetch` & `node:crypto`)
- **Idempotent sticky comments** (updates a single bot-authored review comment in place; falls back to posting a new comment on `403`/`404`)
- **Fork-safe** (exits `0` cleanly when `wireseal-api-key` is absent on fork PRs, and writes to GitHub Job Summary when `GITHUB_TOKEN` is read-only)

## 5-Line Quickstart

1. Mint a free scoped API key at [wireseal.dev/keys](https://wireseal.dev/keys) and save it as repository secret `WIRESEAL_API_KEY`.
2. Add `.github/workflows/wireseal-review.yml`:

```yaml
name: Wireseal PR Review

on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - name: Review Pull Request at $0.00
        uses: arshiaxbt/wireseal-action@v1
        with:
          wireseal-api-key: ${{ secrets.WIRESEAL_API_KEY }}
```

> **Security note:** Always trigger this action on `pull_request`. Never combine `pull_request_target` with checking out untrusted PR head commits in a workflow that holds secrets (`WIRESEAL_API_KEY` or write-scoped `GITHUB_TOKEN`).

## Private Repo Example (Fail-Closed `:zdr` + Fail on Critical)

```yaml
      - name: Strict ZDR Security Review
        uses: arshiaxbt/wireseal-action@v1
        with:
          wireseal-api-key: ${{ secrets.WIRESEAL_API_KEY }}
          model: wireseal/auto-code:redact:compact
          zdr-only: 'true'
          fail-on-critical: 'true'
          focus: 'authentication, SSRF, SQL injection, race conditions'
```

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `wireseal-api-key` | `""` | Your `wsl_live_...` key from [wireseal.dev/keys](https://wireseal.dev/keys). Skips cleanly with exit `0` when empty on fork PRs. |
| `model` | `wireseal/never-stop:redact:compact` | Wireseal model slug or virtual alias with composable modifiers |
| `zdr-only` | `false` | Appends `:zdr` and sends `X-Wireseal-Zdr-Only: true` (fail-closed HTTP 422 on non-ZDR pools) |
| `max-diff-chars` | `28000` | Diff budget after excluding lockfiles, build outputs, and binaries |
| `verify-receipt` | `true` | Persists and verifies the Ed25519 receipt signature offline against `/v1/jwks` |
| `fail-on-critical` | `false` | Fails the workflow if one or more `[CRITICAL]` findings are reported |
| `focus` | `""` | Optional extra focus prompt (e.g. `security, performance`) |
| `api-base-url` | `https://api.wireseal.dev/v1` | HTTPS-only SSRF-validated Wireseal gateway base URL (override for self-hosted gateways) |
| `github-token` | `${{ github.token }}` | Token for posting/updating the PR comment |

## Outputs

| Output | Description |
| :--- | :--- |
| `receipt-id` | Signed Wireseal receipt ID |
| `receipt-verified` | `true` if offline Ed25519 verification against JWKS succeeded |
| `model-served` | Canonical model ID that executed the review |
| `upstream-provider` | Upstream zero-card provider pool that served the review |
| `critical-count` | Number of `[CRITICAL]` findings detected |

## License

Apache-2.0 — see [LICENSE](LICENSE).
