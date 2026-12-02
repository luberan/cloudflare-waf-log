# Contributing

Thanks for taking the time to contribute! This is a small project — issues and pull requests are welcome.

## Reporting bugs

Before opening an issue, please check the [existing issues](../../issues) to avoid duplicates.

When filing a bug report, include:
- What you were doing
- What you expected to happen
- What actually happened (error messages, screenshots, network responses)
- Browser / OS, Cloudflare plan (Free / Pro / Biz / Ent), and roughly how many WAF events your zone produces per day

For **security vulnerabilities**, please follow [SECURITY.md](SECURITY.md) instead.

## Suggesting features

Open an issue describing the use case. Keep in mind the project's scope:

- Multi-account WAF event dashboard
- Must keep working on the **Cloudflare Free tier**
- No build step (vanilla HTML/JS frontend, TypeScript Worker)
- No backing database — everything is computed on demand from the Cloudflare GraphQL API + Worker Cache API

Features that would require a paid CF plan, a build pipeline, or persistent storage are unlikely to be merged into the core. They are great candidates for forks.

## Development setup

Use Node.js 22 or newer (CI tests Node.js 22, 24 and 26).

```powershell
git clone https://github.com/<your-fork>/cloudflare-waf-log.git
cd cloudflare-waf-log
npm ci

# Create .dev.vars with at least one account (NEVER commit this file)
@'
CFACC_PERSONAL_LABEL=My account
CFACC_PERSONAL_ACCOUNT=00000000000000000000000000000000
CFACC_PERSONAL_TOKEN=cf_xxx
ALLOW_UNAUTHENTICATED_LOCAL_DEV=true
'@ | Out-File -Encoding utf8 .dev.vars

npm run dev
```

Open <http://localhost:8787>.

See the [README](README.md#cloudflare-api-token--how-to-create-one) for token creation instructions.

## Coding conventions

- **TypeScript** (Worker) — strict mode, no unused vars, no `any` unless interfacing with untyped GraphQL responses.
- **Vanilla JS** (frontend) — no framework, no build step. Keep it dependency-free.
- **2 spaces** indentation everywhere.
- **Comments in English**, kept short and useful (explain *why*, not *what*).
- **No emojis in code** (the one in the dashboard title is intentional).
- **Avoid over-engineering** — this is a small dashboard, not a platform. Don't add abstractions for one-time operations.

Run the same checks as CI, including a production dry-run and dependency audit, before pushing:

```powershell
npx playwright install chromium
npm run check:ci
```

Install Chromium once after `npm ci`, and again after updating Playwright.
This runs `npm run check`, `npm run test:browser`, `npm run deploy:dry-run`, and
`npm run check:audit`. On Linux, use `npx playwright install --with-deps chromium`
if browser system libraries are missing.
Browser smoke tests use synthetic API responses and the real vendored Chart.js in Chromium.
They do not start a development server, contact Cloudflare, or use account tokens.
The separate, required Dependency audit job checks `package-lock.json` for high and critical
advisories without installing dependencies. It includes development tools because they
execute during development and deployment. Run `npm run check:audit` to reproduce an
audit failure even when all tests pass.
Update the affected dependency; do not bypass the audit or use `npm audit fix --force` to make CI pass.
For a direct dependency, commit both `package.json` and `package-lock.json`.
For a compatible transitive fix, use `npm update <package> --package-lock-only` and commit
`package-lock.json`; no override is needed when the existing version ranges accept the fix.
If an upstream tool pins the vulnerable version and no patched tool release is available,
use a version-scoped override for a patched compatible major (for example,
`"undici@^7.0.0": "^7.30.1"`). Do not force other major versions onto that version.
Regenerate `package-lock.json` with `npm install --package-lock-only`, and remove the override
once the upstream dependency resolves to a patched version without it.
The `miniflare` override currently requires `ws` 8.23.0 or later within v8 for
[GHSA-37g9-w4hg-h9qr](https://github.com/advisories/GHSA-37g9-w4hg-h9qr).
Then run `npm ci` and `npm run check:ci` to verify the locked dependency tree.
Dependabot checks npm releases every day at 04:17 UTC, including weekends, so upstream fixes
are proposed sooner. GitHub Actions dependencies are checked weekly, including pinned commit SHAs.
Update PRs still need to be reviewed and merged.
CI also runs daily at 06:17 UTC on `main` to detect new advisories without waiting for a PR,
and can be started manually from GitHub Actions. A newly disclosed vulnerability can still
fail CI until its fix is merged; the audit must remain enabled.
Push checks run only on `main`; pull requests are always checked, and superseded PR runs are cancelled.
The stable `check` status requires tests on every configured Node.js version, browser tests,
the dependency audit, and PR dependency review.
The `main` ruleset requires that status and CodeQL results without high or critical security findings.

### Updating vendored Chart.js

Chart.js is a development dependency so Dependabot, dependency review, and `npm audit` can track it.
The deployed frontend still uses checked-in assets and needs no install or build step.
After a Chart.js update, including a Dependabot PR, regenerate its bundle and license:

```powershell
npm ci
npm run vendor:chart
npm run check:ci
```

Commit both vendored files together with the dependency changes. `npm run check:vendor` rejects
copies that differ from the locked npm package, allowing only Git's line-ending conversion.

For async UI regression tests, wait for the mocked response to finish processing before asserting
that stale data was ignored. Verify that removing the relevant guard makes the test fail.
Close JSDOM windows in `afterEach` so cleanup also runs after a failed assertion.

## Pull request process

1. **Fork** the repo and create a feature branch from `main`.
2. **Make your change.** Keep the diff focused — one logical change per PR.
3. **Update [README.md](README.md)** if you add/change a user-visible feature or an API endpoint.
4. **Test locally** with `npm run dev`. Verify the dashboard still loads and the affected feature works end-to-end. Run `npm run check:ci` for the automated checks, Wrangler dry-run, and dependency audit.
5. **Open a PR** against `main`. The PR title becomes the squash-merge commit message, so make it descriptive (e.g. `Add CSV export filter for ASN`).
6. **Wait for review.** Copilot code review runs automatically; a maintainer will follow up.

PRs are merged via **squash merge** so each PR produces exactly one commit on `main`.

## Commit messages

Use the imperative mood ("Add X", "Fix Y", not "Added"/"Fixes"). Keep the first line under ~72 chars. Body optional but appreciated for non-trivial changes.

## License

By submitting a contribution, you agree that your code will be released under the same [MIT License](LICENSE) as the rest of the project.
