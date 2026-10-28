# Changelog (internal)

_Full work log — every item, including internal/dev work. The curated public changelog is CHANGELOG.md._

## v3.16.0 — (in progress)

### ✨ New
- (pending) New checks for infrastructure-as-code: public storage buckets, open firewall rules, wildcard cloud permissions and secrets in Terraform files.
- (pending) Add a package-health script, rubric and optional pre-install and secret-write hooks
- (pending) Add small gap-fillers: AI component inventory, Angular sinks, lifecycle-script patterns

## v3.15.0 — (in progress)

### ✨ New
- (pending) New data-integrity skill: races, isolation, idempotency, retry and queue abuse, framed as attacker-reachable bugs.
- (pending) Add an eval suite with graders, decoys and trigger tests for the skills
- (pending) Tighten audit finding quality: dismissal tests, severity rubric and dismissed table
- (pending) Make PR-diff audits history-aware and recon an entry-point inventory
- (pending) Add a .secaudit/model.md convention for exposure, invariants and accepted risks

## v3.14.0 — 2026-10-23

### ✨ New
- Add a php-security skill covering PHP2Shell and PHP runtime floors
- Flag Node2Shell: Brotli on untrusted input and EOL Node.js lines
- Cover the Storybook dev-server code-injection advisory (CVE-2026-114125)
- Add pwn.watch as an optional live-incident source in monitor-deps.py
- Maintainer automation: pwn.watch advisory watcher opens locked issues per incident; a capped Copilot dispatcher turns eligible ones into reviewed PRs at zero Actions minutes.

## v3.13.0 — 2026-10-20

### ✨ New
- Secaudit can now be installed in Codex as well as Claude Code.

## v3.12.1 — 2026-10-20

### ⚡ Improved
- A shorter plugin description so the plugin manager's update and disable options stay on screen.

## v3.12.0 — 2026-10-19

### ✨ New
- Next.js and React version checks now flag the latest critical fixes.
- Dependency checks no longer treat an empty advisory lookup as proof a package is safe.
- New checks for rich-text editors, document import and HTML sanitizing.
- New checks for keeping each tenant's data separate across caches, jobs, domains and search.
- Audits now review the AI-agent settings, hooks and MCP servers a project ships.
- Deeper Drizzle ORM checks for unsafe writes and race conditions.
- New browser-side checks for content security policy, Trusted Types and cross-window messaging.
- New checks for cached per-user data, Server Actions and image settings in modern React apps.
- Deeper FiveM server checks for server settings, game events and cross-resource calls.

### 🐛 Fixed
- Audits treat a project's bundled helper agents with appropriate caution.
- OWASP Secure Headers project page moved to owasp.org/projects

## v3.11.0 — 2026-10-16

### ✨ New
- Logging checks now flag tracing setups that send your database account names to monitoring tools.

### 🐛 Fixed
- The source link for the May 2026 TanStack supply-chain incident points to its current home again.
- The Nuxt release-announcements source link points to its current address.

## v3.10.0 — 2026-10-16

### ✨ New
- New checks for live-updating features such as WebSockets, server-sent events and long-polling, covering who can connect and which updates they receive.
- New checks for self-hosted Postgres, covering row-level security set up through Drizzle, realtime notifications and database roles.
- New checks for Discord bots and Discord sign-in, covering bot tokens, command permissions and role syncing.
- Sign-in checks now cover apps that keep users logged in across several domains, including customer-owned custom domains.
- New checks for FiveM game servers and the web services they connect to.
- Cryptography checks now cover invite and join codes, stored access keys and encrypted stored secrets such as webhook URLs.
- New checks for backend and internal services that are reachable from the internet by mistake.
- Audits now hunt for repeats of every confirmed issue elsewhere in the code and check what happens when a setting is missing.

### 🐛 Fixed
- Version-check advice now reflects the security fixes released over the past month.
- Some search commands in the proxy checks silently matched nothing; they now find what they are meant to.

## v3.9.0 — 2026-09-16

### ✨ New
- Version checks now cover several more widely used web frameworks, ORMs and proxies.
- New checks for GitHub Actions workflows, covering workflows that hand secrets to untrusted pull requests, unpinned third-party actions and over-broad token permissions.
- New checks for apps deployed on Cloudflare Workers with Hono, D1, KV and R2 bindings.
- Data-access checks now recognise Drizzle ORM and SQLite-based databases such as Turso and D1.
- New checks for social sign-in and OAuth flows, on both the app side and the identity-provider side.
- New checks for apps that let users sign in through NextAuth, including how linked accounts are matched.
- New checks for apps served through a reverse proxy or tunnel, covering which forwarded request details the app should believe.
- New checks for apps deployed to Kubernetes with Helm charts, covering cluster permissions, pod settings and chart values.
- Incoming webhook checks now cover chat and developer platforms such as Discord, Slack and GitHub, not only payment providers.

### 🐛 Fixed
- The automated freshness check no longer raises a false alarm when one paragraph names fixes for two different issues.

## v3.8.0 — 2026-08-25

### ✨ New
- A drop-in scheduled check that watches an app's own dependencies and tells you which issues are actually being exploited, instead of listing everything that could be updated.
- Payment webhook checks now cover replayed and duplicated events, sender verification, and secret rotation; dependency checks verify lockfiles use secure download URLs.

## v3.7.0 — 2026-08-25

### ✨ New
- Whole-app audits now run each area in its own worker, so large projects get read thoroughly instead of sampled.
- Findings are now ranked by how likely an issue is to actually be exploited, and the audit flags runtimes that no longer receive security updates.
- New checks for apps selling subscriptions through mobile in-app purchase.
- New checks for apps using Clerk for sign-in.
- New checks for file and image storage, covering who can read uploaded files and for how long.

## v3.6.0 — 2026-08-24

### ✨ New
- Version checks now cover several more widely used frameworks and the Node.js runtime itself.
- When a container is running, the audit can now confirm container findings against it instead of reporting them as suspected.
- New checks for apps that connect AI agents to external tools, covering the permissions those connections are granted.

### 🐛 Fixed
- The automated freshness check now also verifies versions named as a fix for a specific issue, catching outdated upgrade advice it previously skipped.

## v3.5.0 — 2026-08-24

### ✨ New
- Adds a script that re-checks every version and link the skills cite, so outdated advice is caught automatically instead of drifting unnoticed.
- New checks for projects using Prisma with Postgres, including tenant isolation and vector search used by AI features.
- New checks for apps built with Better Auth, covering session handling, organization roles, and account linking.
- New checks for containerised projects, covering image contents, published ports, and runtime permissions.
- New checks for Python backends built with FastAPI or Django.
- AI checks now cover chat apps end to end, including conversation history, retrieval, and how tools are given access to data.
- Existing checks now recognise Python equivalents alongside the JavaScript ones.

## v3.4.0 — 2026-08-21

### ✨ New
- Dependency checks no longer rely on advisory scanners alone, so a compromised package that was never formally reported can still be caught.
- The version check now recognises a recent group of framework authentication flaws, including two that are known to be under active attack.

### 🐛 Fixed
- Version-check advice now points at genuinely patched releases; several entries previously named a version that was still vulnerable.
- All OWASP category references now match the current 2025 Top 10 numbering.
- AI and MCP guidance now tracks the 2026 LLM Top 10 and the current Model Context Protocol revision.
- Repairs one dead documentation link and four that had moved.

## v3.3.1 — 2026-07-20

### ✨ New
- When auditing Convex or Expo apps, the audit now points you to the official build guides for those platforms and checks their recommended security settings.

## v3.3.0 — 2026-07-19

### ✨ New
- You can now point the audit at just your current branch or a pull request's changes, getting a fast, focused review of what you changed instead of the whole app.
- Audit reports now connect related weaknesses into a single step-by-step attack path, so you can see how separate issues combine into a real-world risk.
- Audits now begin by mapping your app's attack surface and end with a check for anything the sweep missed, making the review more thorough.
- Every reported issue is now backed by a verified spot in your code and a concrete attack path, so you get fewer false alarms.

## v3.2.0 — 2026-07-17

### ✨ New
- Version and dependency checks now look up the latest published security advisories as they run, so you're alerted to newly disclosed issues instead of relying only on a built-in list.
- The audit can now optionally run your app and actively test it to confirm real vulnerabilities and filter out false alarms.
- Audits now start with your highest-risk areas, can zero in on a single part of your app such as the admin area, and double-check each finding before reporting it.

### 🐛 Fixed
- Security audits now mask any secrets they find in their reports instead of repeating the real values, so running an audit can't itself leak a credential into logs or transcripts.

## v3.1.0 — 2026-06-28

### ✨ New
- Every security check is now backed by cited sources, and the audit covers the full OWASP Top 10 with new checks for cryptography, web vulnerabilities (XSS, SSRF, file uploads), and security logging.

## v3.0.0 — 2026-06-27

### ✨ New
- Secaudit is now a one-step installable plugin with sharper, more focused security checks and new coverage for Expo, React Native, and Convex apps.
