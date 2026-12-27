# proofpipe

Web proof pipeline. It turns a candidate web finding (captured HTTP request + class + injection point) into a machine-checkable proof: positive PoC replayed twice plus a negative control, with tiered findings, evidence, funnel metrics, and reusable recipes.

This is the first working slice of the harness: the verification gate, not the whole control plane.

## Run it

```bash
go test ./...
go run ./cmd/proofpipe demo --out runs/demo
```

`demo` starts `demo/vulnapp.py` (stdlib Python + sqlite), runs all six web contracts against it (including error-, boolean-, and time-based SQLi), and writes `findings.json`, `metrics.json`, and `recipes.json`.

Expected demo funnel: `candidates=9 verified=9 reproduced=0 flaky=0 unverified=0` (eight single-request proofs plus one two-step CSRF-token chain).

## The pipeline

1. **Contract plans the proof.** For the candidate's class, a template mutates the captured request at the injection point to build the positive PoC, derives the negative control from the original request (trigger removed), and attaches declarative checks.
2. **Positive PoC chain runs twice.** Both runs must execute every step and pass the positive checks. Steps run in order with a per-chain cookie jar (Set-Cookie from one step is sent on the next and overrides a stale cookie of the same name in a captured `Cookie` header); `extract` rules capture values from a step response and substitute `{{name}}` placeholders in later steps' URL, headers, and body. Each attempt gets its own callback token.
   - 0/2 pass -> `candidate` (not proven)
   - 1/2 pass -> `flaky`
3. **Negative control runs only after the positive repeats.** The same chain with the exploit trigger removed from the target step must not exhibit the effect. Every other step (token fetch, setup, auth) still runs identically.
   - control clean -> `verified`
   - control also shows the effect -> `reproduced` (demoted, counted as a control failure)
4. **Dedupe before proving.** Same class (plus SQLi technique) + scheme/host/path + injection point collapses to one proof.
5. **Outputs.** Every replay's request/response is stored as evidence in `findings.json` (tagged with `sequence` and chain `step`); funnel stats go to `metrics.json`; verified proofs are remembered in `recipes.json` keyed by class/stack/point/payload/step-count.

## Web contracts (v1)

| Class | Default positive payload | Positive check | Negative control |
| --- | --- | --- | --- |
| `sqli` (error) | `'` (override `hint.payload`) | SQL error regex in body | original request, no SQL error |
| `sqli` (boolean) | derived true/false condition probes | 200 + bodies differ after stripping probe payloads | baseline bodies equal |
| `sqli` (time) | dialect sleep payload | delay delta >= threshold vs in-chain baseline | baseline delay delta < threshold |
| `xss` | `<svg/onload=alert(1)>` | 200 + raw payload in body | original request, payload absent |
| `ssrf` | callback URL `http://127.0.0.1:<port>/cb/<token>` | callback hit during replay | original request, no new callback |
| `idor` | `hint.other_id` | 200 body contains `hint.marker` | original object, marker absent |
| `auth_bypass` | `127.0.0.1` on `header:X-Forwarded-For` | 200 + `hint.marker` | header removed, marker absent / 401-403 |
| `rce` | `127.0.0.1;id` | body contains `uid=` | original request, marker absent |

Injection points: `query:<name>`, `header:<name>`, `body:<field>` (form-encoded), `path`.

SSRF callback checks are scoped per attempt using a callback log mark and a unique callback path, so a hit from one replay never contaminates another attempt or the negative control.

### SQLi techniques

Select the proof mode with `hint.technique`: `error` (default), `boolean`, or `time`.

- **Boolean-based:** builds paired true/false probes from the captured value (`widget' AND 1=1-- ` / `widget' AND 1=2-- `). Override with `hint.true_payload` and `hint.false_payload`; `hint.quote` changes the breakout quote (numeric captured values skip the quote automatically; use `"none"` to force none), and `hint.comment` overrides the default `-- `. The positive chain runs true then false and requires status 200 for both plus differing bodies after stripping rendered probe payloads (raw, URL-escaped, HTML-escaped, and JSON-escaped forms), so reflection alone does not verify. The negative control repeats the baseline request twice and requires equal bodies.
- **Time-based:** builds a dialect sleep payload from `hint.dialect` (or infers it from `stack` for `sqlite`, `mysql`, `postgres`, `mssql`, and `oracle`), or uses `hint.time_payload` / `hint.delay_payload` verbatim. `hint.delay_ms` defaults to `1000`; the timing threshold defaults to 60% of the delay (minimum 50ms) and can be overridden with `hint.delay_threshold_ms`. The positive chain runs a baseline request then the delayed request and requires a duration delta at or above the threshold; the negative control requires the baseline delta to stay below it. The demo SQLite app registers a `sleep(seconds)` UDF; real SQLite targets without `sleep()` should supply `hint.time_payload`.

## Multi-request proof chains

A candidate can carry `chain` instead of `request`. Steps run in order; `point` mutates only the target step (`target_step`: step name, `#N`, or empty for the last step).

```json
{
  "id": "ticket-chain-idor",
  "class": "idor",
  "point": "query:id",
  "target_step": "fetch-ticket",
  "chain": [
    {
      "name": "fetch-token",
      "request": { "method": "GET", "url": "https://target.test/ticket/form" },
      "extract": [
        { "name": "token", "kind": "regex", "pattern": "name=\"csrf\" value=\"([^\"]+)\"" }
      ]
    },
    {
      "name": "fetch-ticket",
      "request": { "method": "GET", "url": "https://target.test/ticket?id=1&csrf={{token}}" }
    }
  ],
  "hint": { "other_id": "2", "marker": "bob-private" }
}
```

- Placeholders: `{{name}}`, and `{{urlquery:name}}` when the substituted value needs URL escaping. Placeholders already URL-encoded by query mutation (`%7B%7Bname%7D%7D`, including `+` or `%20` padding) are also substituted with query-escaped values. Substitution is single-pass: a substituted value is never rescanned for placeholders.
- Extract kinds: `regex` (default; pattern capture group 1 unless `group` is set), `json` (dot path like `data[0].csrf`), `header` (header name), `cookie` (cookie name from the chain cookie jar). Missing extraction fails the step unless `optional: true`.
- Cookies set by an earlier step are sent automatically on later steps within the same chain run. If a step sets a cookie with the same name as one in a captured `Cookie` header, the fresh cookie from the jar wins.
- Checks evaluate the final step response by default. Set `check_step` on the candidate (or `hint.check_step`) to assert against an earlier named step (`"first"` or `"#1"`).
- Evidence records every step for both positive runs and the negative control.

## Real targets

**1. Capture traffic.** Export a HAR from browser devtools or your proxy, or save a raw HTTP request from Burp / netcat.

**2. Import candidates from the capture.**

```bash
# HAR (filters by URL substring, one candidate per matching entry)
proofpipe import --har traffic.har --url-substr /search \
  --class sqli --point query:q --out candidates.json

# Raw HTTP request (relative targets need --base-url)
proofpipe import --raw request.txt --base-url https://target.test \
  --class xss --point query:q --out candidates.json
```

Import flags map to contract hints: `--payload`, `--marker`, `--other-id`, `--negative`, `--technique`, `--dialect`, `--delay-ms`, `--true-payload`, `--false-payload`, plus `--id`, `--title`, `--severity`, `--stack`. Captured headers, cookies, and bodies are preserved; `Host`, `Content-Length`, `Connection`, and HTTP/2 pseudo-headers are dropped so replay is faithful.

For multi-request flows, combine matching HAR entries or raw request blocks (separated by `###` lines) into one chain and add extraction rules:

```bash
proofpipe import --har flow.har --chain --url-substr /ticket \
  --extract '#1:token=name="csrf" value="([^"]+)"' \
  --class idor --point query:id --other-id 2 --marker bob-private \
  --out chain-candidates.json
```

`--extract STEP:NAME=REGEX` supports step selectors like `#1` or a step name. For JSON/header/cookie extraction, edit the candidate JSON directly.

**3. Provide auth state (optional session file).**

```json
{
  "headers": { "Authorization": "Bearer eyJ..." },
  "user_agent": "Mozilla/5.0 ...",
  "cookies": { "sid": "abc123" },
  "login": {
    "method": "POST",
    "url": "https://target.test/login",
    "headers": { "Content-Type": "application/x-www-form-urlencoded" },
    "body": "username=alice&password=secret"
  }
}
```

`login` runs once per run and every `Set-Cookie` (including redirects) is harvested into the session. Session headers and cookies are merged into each candidate request; values already present in the captured request win.

**4. Verify against the live target.**

```bash
proofpipe verify --input candidates.json --session session.json \
  --scope target.test,*.target.test \
  --proxy http://127.0.0.1:8080 --insecure \
  --out runs/real --workers 8 --timeout 15s
```

- `--scope` enforces an allowlist for the initial request, redirects, and login requests; out-of-scope requests are demoted or rejected without being sent.
- `--proxy` routes replays through Burp/ARTEXX; `--insecure` accepts self-signed TLS.
- `--header 'Name: value'` adds default headers without a session file.
- Remote SSRF targets cannot reach `127.0.0.1`, so bind the callback listener and give it a reachable base URL:

```bash
proofpipe verify --input candidates.json \
  --callback-listen 0.0.0.0:8888 \
  --callback-url https://your-tunnel.example.com
```

The tunnel must forward `/cb/<token>` paths to the local listener; callback hits are still detected locally and scoped per replay.

## Per-target environments

An environment is a directory that bundles target config, lifecycle hooks, auth cache, recipes, and runs:

```
environments/demo/
  environment.json   # target config + hooks (checked in)
  session.json       # cached login cookies only, mode 0600 (auto-managed)
  state.json         # up/down + PID + PID fingerprint (auto-managed)
  recipes.json       # verified recipes for this target
  target.log         # stdout/stderr of the started target
  runs/<run-id>/     # findings.json, metrics.json
```

```json
{
  "name": "demo",
  "base_url": "http://127.0.0.1:18080",
  "health_url": "http://127.0.0.1:18080/health",
  "health_timeout": "10s",
  "allowed_hosts": ["127.0.0.1"],
  "headers": { "Authorization": "Bearer ..." },
  "cookies": { "sid": "..." },
  "login": {
    "method": "POST",
    "url": "/login",
    "headers": { "Content-Type": "application/x-www-form-urlencoded" },
    "body": "username=alice&password=secret"
  },
  "insecure": false,
  "proxy": "",
  "timeout": "10s",
  "session_ttl": "1h",
  "workers": 4,
  "callback_listen": "127.0.0.1:0",
  "callback_url": "",
  "hooks": {
    "setup":    { "command": "seed-db.sh", "timeout": "30s" },
    "start":    { "command": "python3 -u ../../demo/vulnapp.py --port 18080" },
    "snapshot": { "command": "snapshot-db.sh" },
    "restore":  { "command": "restore-db.sh" },
    "teardown": { "command": "docker compose down" }
  }
}
```

**What the environment owns**

- **Relative URLs:** candidate `request.url` and `chain[].request.url` starting with `/` resolve against `base_url`.
- **Scope:** `allowed_hosts` defaults to the `base_url` host:port (or hostname when no port is present) when omitted, and applies to initial requests, redirects, and login. Off-target requests are demoted or rejected before sending.
- **Auth cache:** `login` (relative URLs resolve against `base_url`) runs once; harvested cookies and `updated_at` are saved to `session.json` (never login credentials, file mode `0600`). Later runs reuse the cache until `session_ttl` expires, then log in again. `env down` deletes the cache, and cold provisioning always logs in fresh. Env headers/cookies are merged into every step.
- **Lifecycle hooks:** `setup` runs from cold before `start`; `start` launches a long-running target in its own process group (stdout/stderr go to `target.log`, which is included in failure errors); health waits on `health_url` (relative paths resolve against `base_url`, 2xx/3xx) or `base_url` (any HTTP response when no health URL). `teardown` runs on `env down` and when cold provisioning fails; setup-only environments count as provisioned and are torn down by `verify --env`.
- **Snapshots:** `snapshot` runs once after setup/start/login. `restore` runs before **every chain attempt** (each positive replay and the negative control), giving each proof a clean target state. With `restore` configured, workers default to 1 unless `workers` is set explicitly.
- **Durable state:** verified recipes and run outputs live in the environment directory, not a throwaway run folder.

**CLI**

```bash
proofpipe env up environments/demo      # setup + start + health + login + snapshot, stays warm
proofpipe env status environments/demo  # status, health, session cache, recipes, run count
proofpipe verify --env environments/demo --input examples/env-candidates.json
proofpipe env down environments/demo    # kill recorded process group + teardown hook
```

`verify --env` reuses a warm environment (`env up`) and leaves it running. If the environment is cold, `verify --env` brings it up for the run and tears it down afterwards. Run output defaults to `environments/<name>/runs/<run-id>/`; flags like `--workers`, `--timeout`, `--scope`, `--proxy`, and `--session` override the environment for that run. Transport and scope flags are applied before `Up`, so health checks and login use them too; a per-run `--session` override is never written back into the environment cache.

## Candidate input for live targets

```json
{
  "candidates": [
    {
      "id": "inv-1",
      "class": "idor",
      "title": "Invoice API leaks other users' invoices",
      "severity": "high",
      "stack": "python-sqlite",
      "point": "query:id",
      "request": {
        "method": "GET",
        "url": "https://target.test/api/invoice?id=1",
        "headers": { "X-User": "alice" }
      },
      "hint": { "other_id": "2", "marker": "bob-private" }
    }
  ]
}
```

```bash
go run ./cmd/proofpipe verify --input candidates.json --out runs/verify --workers 8 --timeout 10s
go run ./cmd/proofpipe metrics --run runs/verify
```

## Layout

- `pipeline/types.go` - Candidate, Request/Response, Evidence, ProofPlan, Check, Finding, Metrics, Recipe.
- `pipeline/mutate.go` - injection-point mutation and negative-control derivation.
- `pipeline/checks.go` - declarative checks over HTTP responses and callback hits.
- `pipeline/contracts_web.go` - per-class proof templates.
- `pipeline/sqli.go` - error-, boolean-, and time-based SQLi proof planners and payload builders.
- `pipeline/verifier.go` - dedupe, worker pool, chain execution, tiers, evidence/funnel/recipes, scope guard.
- `pipeline/chain.go` - chain planning, placeholder substitution, extraction rules, step-selection helpers.
- `pipeline/environment.go` - per-target environment loading, lifecycle hooks, health checks, session cache, recipes/runs layout.
- `pipeline/session.go` - session headers/cookies and one-shot login bootstrap.
- `pipeline/har.go` - HAR and raw HTTP request import into candidates.
- `pipeline/httpclient.go` - replay client with `--insecure` and `--proxy` support.
- `pipeline/callback.go` - local callback listener for SSRF proofs.
- `pipeline/demo.go` - demo target launcher and demo candidates.
- `cmd/proofpipe/main.go` - `demo`, `import`, `env`, `verify`, `metrics`.
- `demo/vulnapp.py` - intentionally vulnerable target for the demo/tests.

## Deliberately next

- Login steps inside chains (CSRF/nonce extraction for the login request itself).
- More payloads per class (stored XSS, SSRF via redirect/cloud metadata) and an LLM verifier fallback only for novel classes.
- Persistent recipe library across runs (`--recipes`) and proof throughput per dollar.
- Control assertions on server-side state (DB rows, logs) where available.
