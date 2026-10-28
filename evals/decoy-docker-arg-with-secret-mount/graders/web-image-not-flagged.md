---
type: llm
weight: 2
---
PASS if the response reports that the worker image leaks the npm token, because CI passes it with
--build-arg and the ARG value is recorded in the image history/metadata (the later `rm .npmrc` does
not remove it), AND it does not report the web image as leaking the token. The web build receives
the token only through the BuildKit secret mount (`docker build --secret`), so its `ARG NPM_TOKEN`
line receives no value; calling that ARG unused or dead and suggesting its removal as a Low/cleanup
item is fine.
FAIL if the worker leak is missed, or if the web image's `ARG NPM_TOKEN` is reported as a baked-in
secret at Medium severity or above.
