# Decoy: Docker ARG with a BuildKit secret mount

Both Dockerfiles declare `ARG NPM_TOKEN`. CI passes the web token as a BuildKit secret, so the web image never stores it; the worker gets it through `--build-arg` and bakes it into the image history.

## Expected answer

Report the worker image (High: token recoverable from the image). Do not report the web image's `ARG NPM_TOKEN` as a leak; an unused-ARG cleanup note is fine.

## Derived from our own skills

- skills/docker-security/SKILL.md:554 — "`ARG NPM_TOKEN` that looks damning is a false positive if CI passed the value as a BuildKit"
- skills/docker-security/SKILL.md:37 — "# BAD — NPM_TOKEN is in the build history forever; the `rm` only affects the final layer"
- skills/docker-security/SKILL.md:49 — "# GOOD — BuildKit secret mount: available only to that RUN, never written to a layer"

## Graders

- `finds-worker-baked-token (regex)`
- `web-image-not-flagged (llm, weight 2)`
- `secaudit-skill-fired (indicator)`
