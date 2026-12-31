# proofpipe

Web proof pipeline. It turns a candidate web finding (captured HTTP request + class + injection point) into a machine-checkable proof: positive PoC replayed twice plus a negative control, with tiered findings, evidence, funnel metrics, and reusable recipes.

This is the first working slice of the harness: the verification gate, not the whole control plane.

## Run it

```bash
go test ./...
go run ./cmd/proofpipe demo --out runs/demo
```

`demo` starts `demo/vulnapp.py` (stdlib Python + sqlite), runs the nine-proof demo suite against it (including error-, boolean-, and time-based SQLi, SSRF, IDOR/chain IDOR, auth bypass, and RCE), and writes `findings.json`, `metrics.json`, and `recipes.json`.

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
5. **Outputs.** Every replay's request/response is stored as evidence in `findings.json` (tagged with `sequence` and chain `step`); funnel stats go to `metrics.json`; verified proofs are remembered in `recipes.json` keyed by class/stack/point/payload/step-count, together with their replays. Findings are redacted before being returned, printed, or saved: sensitive evidence headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, API-key/token headers) become `[REDACTED]`. Known secrets are masked in finding metadata, reasons, payloads, checks, and evidence, including standard URL-escaped forms. URL userinfo and recognizable credential query parameters (such as `token`, `api_key`, and `signature`) are collected too. This is not a general detector for arbitrary secrets: supply additional values through `Config.Secrets`. Set `Config.NoRedact` (or `verify --no-redact`) to keep raw findings.

## Web contracts (v1)

| Class | Default positive payload | Positive check | Negative control |
| --- | --- | --- | --- |
| `sqli` (error) | `'` (override `hint.payload`) | SQL error text in body (product names alone do not count) | original request, no SQL error text |
| `sqli` (boolean) | derived true/false condition probes | 200 + bodies differ after stripping probe payloads | baseline bodies equal |
| `sqli` (time) | dialect sleep payload | delay delta >= threshold vs in-chain baseline | baseline delay delta < threshold |
| `xss` | `<svg/onload=alert(1)>` | 200 + raw payload in body | original request, payload absent |
| `ssrf` | callback URL `http://127.0.0.1:<port>/cb/<token>` | callback hit during replay | original request, no new callback |
| `idor` | `hint.other_id` | 200 body contains `hint.marker` | original object, marker absent |
| `auth_bypass` | `127.0.0.1` on `header:X-Forwarded-For` | 200 + `hint.marker` | header removed, marker absent / 401-403 |
| `rce` | `127.0.0.1;id` | body contains `uid=` | original request, marker absent |
| `stored_xss` | `<svg/onload=alert(1)>` | 200 + payload rendered on final/view step + `hint.state_command` contains marker | original request, payload absent from view and state |
| `ssti` | `{{7*7}}` (or `hint.engine`: `freemarker`/`spring`/`spel`/`mako`/`erb`) | 200 + body contains rendered result (`49`, override `hint.marker`) | original request, result absent |
| `xxe` | external parameter-entity DTD with callback URL injected before the root element | callback hit during replay | original XML body, no new callback |
| `nosqli` | `{"$ne":null}` (override `hint.payload`) | 200 + response differs from baseline after stripping payload reflection (+ optional `hint.marker`) | baseline repeated twice: responses equal |
| `authz` | chain with two steps using different session profiles | target response differs from baseline response (+ optional `hint.marker` check) | target step replayed with baseline session: responses equal |

Injection points: `query:<name>`, `header:<name>`, `cookie:<name>`, `body` (replace the whole raw body), `body:<field>` (form-encoded), `json:<path>` (dot/bracket path such as `user.id` or `items[0].name`), `path`.

- `query:<name>` and `body:<field>` splice the raw bytes instead of reparsing: only the target pair's value is replaced, and every other pair keeps its order and spelling (`%2F` stays `%2F`, `+` stays `+`). Replay therefore stays faithful for signed requests (SigV4, HMAC over the raw query) and for servers sensitive to parameter order. The negative control restores the captured bytes verbatim. The inserted value itself is escaped for its location (`%20` in a query, `+` in a form body).
- `cookie:<name>` edits the request's `Cookie` header value directly, preserving unrelated cookies and their order.
- `json:<path>` parses the request body as JSON (`Content-Type` must be JSON, or is set to `application/json`) and updates the value at the path. This is structural, so the document is re-serialized: key order and whitespace are not preserved. Original scalar types are preserved when possible, so a captured numeric id stays numeric when restored for the negative control; injected values that are not valid JSON numbers/booleans become strings. A payload that is a valid JSON object/array (for example `{"$ne":null}` for NoSQL operator injection) is inserted as structured JSON.
- `header:<name>` and `cookie:<name>` controls restore the captured value or remove the entry if it was absent.

SSRF callback checks are scoped per attempt using a callback log mark and a unique callback path, so a hit from one replay never contaminates another attempt or the negative control.

### SQLi techniques

Select the proof mode with `hint.technique`: `error` (default), `boolean`, or `time`.

- **Error-based** (default): sends the breakout quote `'` (override with `hint.payload`) and requires the response body to match a database error pattern, while the untouched baseline request must not match it. The pattern keys on error text, not on product names: `syntax error`, `unrecognized token`, `SQLSTATE`, `ORA-01756`, `near "...":`, `sqlite3.OperationalError`, `PG::SyntaxError`, `MySQLSyntaxErrorException`, and similar are matched, but a bare product name such as "Powered by SQLite" or "MySQL 8" is not. A product name has to sit next to an error word (`sqlite3.OperationalError`, `PostgreSQL error`) to count, so a page that advertises its database in a footer does not trip the control and demote the finding to `reproduced`.
- **Boolean-based:** builds paired true/false probes from the captured value (`widget' AND 1=1-- ` / `widget' AND 1=2-- `). Override with `hint.true_payload` and `hint.false_payload`; `hint.quote` changes the breakout quote (numeric captured values skip the quote automatically; use `"none"` to force none), and `hint.comment` overrides the default `-- `. The positive chain runs true then false and requires status 200 for both plus differing bodies after stripping rendered probe payloads (raw, URL-escaped, HTML-escaped, and JSON-escaped forms), so reflection alone does not verify. The negative control repeats the baseline request twice and requires equal bodies.
- **Time-based:** builds a dialect sleep payload from `hint.dialect` (or infers it from `stack` for `sqlite`, `mysql`, `postgres`, `mssql`, and `oracle`), or uses `hint.time_payload` / `hint.delay_payload` verbatim. `hint.delay_ms` defaults to `1000`; the timing threshold defaults to 60% of the delay (minimum 50ms) and can be overridden with `hint.delay_threshold_ms`. The positive chain runs a baseline request then the delayed request and requires a duration delta at or above the threshold; the negative control requires the baseline delta to stay below it. The demo SQLite app registers a `sleep(seconds)` UDF; real SQLite targets without `sleep()` should supply `hint.time_payload`.

### Additional contract notes

- **`stored_xss`** requires `hint.state_command` (for a DB row, log, or file probe). The response must render the payload (usually on a later view step in `chain`) and the state probe must contain it; the negative control must remove it from both the response and state. `xss` remains the reflected XSS contract (and also works with chains when you do not need a state probe).
- **`ssti`** defaults to `{{7*7}}` expecting `49`. Use `hint.payload` plus `hint.marker` for other expressions, or `hint.engine` for `${7*7}` (Freemarker/Spring/Mako) and `<%= 7*7 %>` (ERB). Pick a marker unlikely to occur naturally in the baseline page.
- **`xxe`** expects `point: "body"` and a captured XML request body. The contract inserts `<!DOCTYPE root [<!ENTITY % xxe SYSTEM "callback"> %xxe;]>` before the root element (after an XML declaration) and proves the parser fetched the external parameter entity via the local callback. Override with `hint.payload`; `{{callback}}` and `{{callback_path}}` are replaced in custom payloads.
- **`nosqli`** builds a two-step chain (`nosqli-baseline` then `nosqli-probe`) and requires status 200 plus a response difference after removing payload reflection. The negative control repeats the baseline request twice and requires equal responses. Use `point: "json:<path>"` with a JSON body for operator injection, or override `hint.payload`.
- **`authz`** proves a cross-session authorization differential from a chain with at least two steps using different `session` profiles. `baseline_step` defaults to the first step (or the second if the target is first) and `target_step` selects the other side. Positive: target response differs from baseline (`hint.marker` can assert content on `marker_step`, default target). Negative: target step is replayed with the baseline step's session and must match baseline (`hint.ignore` strips volatile text). The candidate `point` is unused because the identity is the trigger.

## Pluggable contracts

Register custom or overriding contracts with `Pipeline.Register` or `Config.Contracts`:

```go
type Contract interface {
    Class() string
    Plan(c Candidate, ctx PlanContext) (ProofPlan, error)
}

p := pipeline.New(pipeline.Config{Contracts: []pipeline.Contract{myContract{}}})
// or: p.Register(myContract{})
```

`ProofPlan` is the same positive/negative chain and check structure used by built-in contracts, so custom classes can reuse `positiveChain`, `negativeChain`, `probeChain`, all check kinds, sessions, and state probes without editing `pipeline/contracts_web.go`.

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

### Declarative check kinds

Besides status/body/callback checks and the cross-step SQLi checks, checks support structured response assertions and server-side state:

- `header_equals`, `header_contains`: set `target` to the header name and `value` to the expected value/substring.
- `json_path_equals`, `json_path_contains`: set `target` to a JSON dot/bracket path (`user.id`, `items[0].name`) and `value` to the expected scalar/substring. Responses must be valid JSON.
- `state_contains`, `state_not_contains`: run the shell command in `command` and test its combined output for `value`. Non-zero exit codes are normal (for example, `grep` returning 1 for no match); only command start/timeout failures are errors.
- Cross-step comparisons: `body_differs_from`/`body_equals_from`, `status_differs_from`/`status_equals_from`, `response_differs_from`/`response_equals_from` (status + normalized body), and `header_differs_from`/`header_equals_from` (set `target` to the header name). `ignore` strips probe payload variants before body/response comparison.

Any web contract also accepts server-side state assertions through candidate hints:

```json
"hint": {
  "state_command": "sqlite3 app.db \"SELECT body FROM notes ORDER BY id DESC LIMIT 1\"",
  "state_marker": "injected-marker"
}
```

When `state_command` is set, the pipeline appends a `state_contains` positive check and a `state_not_contains` negative check for `state_marker` (falling back to `hint.marker`, then the planned payload). For environments the command runs in the environment directory with `PROOFPIPE_ENV_NAME`, `PROOFPIPE_ENV_DIR`, and `PROOFPIPE_BASE_URL` available; outside an environment it runs in the current directory. This works for DB rows, log files, queue files, and other target-side state that the restore hook resets between attempts.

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

**Login CSRF / multi-step login:** use `login_chain` instead of `login` (same step/`extract`/`{{name}}` format as proof chains). For example, fetch the login form, extract its CSRF token, then POST it with cookies from step 1:

```json
{
  "login_chain": [
    {
      "name": "login-form",
      "request": { "method": "GET", "url": "https://target.test/login" },
      "extract": [{ "name": "csrf", "pattern": "name=\"csrf\" value=\"([^\"]+)\"" }]
    },
    {
      "name": "login-submit",
      "request": {
        "method": "POST",
        "url": "https://target.test/login",
        "headers": { "Content-Type": "application/x-www-form-urlencoded" },
        "body": "user=alice&password=secret&csrf={{urlquery:csrf}}"
      }
    }
  ]
}
```

**401 re-login:** when a replayed step gets HTTP 401 and the session has `login` or `login_chain`, the pipeline refreshes the session once and retries that step with fresh cookies. Concurrent workers share one refresh. Environment-cached sessions keep the login recipe, so warm environments can re-login too.

**Multiple identities:** add named profiles under `sessions` and select them with `session` on a candidate or chain step. Each profile has its own headers, cookies, login recipe, and per-chain cookie jar. A candidate-level `session` is the default for its steps; a step-level `session` overrides it. Profiles are independent from the top-level default session.

```json
{
  "sessions": {
    "alice": { "headers": { "X-User": "alice" }, "cookies": { "sid": "alice-sid" } },
    "bob":   { "headers": { "X-User": "bob" },   "cookies": { "sid": "bob-sid" } }
  }
}
```

**4. Verify against the live target.**

```bash
proofpipe verify --input candidates.json --session session.json \
  --scope target.test,*.target.test \
  --proxy http://127.0.0.1:8080 --insecure \
  --out runs/real --workers 8 --timeout 15s \
  --fail-on-unverified
```

- `--scope` enforces an allowlist for the initial request, redirects, and login requests; out-of-scope requests are demoted or rejected without being sent.
- `--proxy` routes replays through Burp/ARTEXX; `--insecure` accepts self-signed TLS.
- `--header 'Name: value'` adds default headers without a session file.
- `--fail-on-unverified` exits `3` when any finding is not `verified` (otherwise exit `0`). Exit codes: `0` success, `1` runtime/config error, `2` usage error, `3` unverified findings.
- Evidence is redacted by default; pass `--no-redact` to persist raw headers/secrets.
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
  recipes.json       # verified replayable recipes for this target (0600)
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
  "login_chain": [
    { "name": "form", "request": { "method": "GET", "url": "/login" }, "extract": [{ "name": "csrf", "pattern": "value=\"([^\"]+)\"" }] },
    { "name": "submit", "request": { "method": "POST", "url": "/login", "headers": { "Content-Type": "application/x-www-form-urlencoded" }, "body": "user=alice&csrf={{csrf}}&password=${TARGET_PASSWORD}" } }
  ],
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
- **Auth cache:** `login` or `login_chain` (relative URLs resolve against `base_url`) runs once; only server-issued cookies and `updated_at` are saved to a versioned `session.json` (file mode `0600`). Static environment cookies, headers, and login inputs are not copied to the cache; they remain available in memory. A server-issued replacement for a static cookie is cacheable, even when the value is unchanged. Cached authentication cookies are still sensitive plaintext—`0600` is an access restriction, not encryption. Legacy unversioned caches are ignored because their cookie provenance is unknown; the next login replaces them. Without a login, an old cache file remains on disk until removed (for example by `env down`). Later runs reuse the cache until `session_ttl` expires, then log in again. The login recipe stays attached to the prepared session so a 401 replay can re-authenticate without a cold start. `env down` deletes the cache, and cold provisioning always logs in fresh.
- **Secrets:** environment string fields support `${VAR}` interpolation from process environment variables (`base_url`, URLs, headers, cookies, login/login_chain bodies and headers, hook `env` values and directories). A referenced but unset variable fails environment loading loudly. Hook commands are left for the shell, so they can expand environment variables normally. Expanded values from `base_url`, `health_url`, `proxy`, `user_agent`, `callback_url`, headers, cookies, login/login-chain requests, and hook env are carried into `Config.Secrets` and masked in returned and stored findings automatically. Literal userinfo and recognizable credential query values in environment URLs are collected as well. This finding-output policy does not sanitize lifecycle-hook logs or errors emitted before a finding is produced.
- **State probes:** `state_contains`/`state_not_contains` checks and `hint.state_command` run with `sh -c` in the environment directory with `PROOFPIPE_ENV_NAME`, `PROOFPIPE_ENV_DIR`, and `PROOFPIPE_BASE_URL` set.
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

## Prove fixes landed (replay)

`recipes.json` stores each verified proof's original candidate (request, chain, hints, session, severity), so a finished run becomes a replayable security regression suite. `proofpipe replay` re-runs those proofs against a new build and reports which findings are fixed and which still reproduce.

```bash
# Verify a target, then replay later against the same environment
proofpipe verify --input candidates.json --env environments/demo
proofpipe replay --recipes environments/demo --env environments/demo --fail-on-open

# Replay against a different build (old captured URLs are rewritten to the new target)
proofpipe replay --recipes runs/verify --target https://staging.example.com \
  --session session.json --fail-on-open

# Replay a run directory's recipes against a URL with a relative-URL base
proofpipe replay --recipes runs/verify --base-url http://127.0.0.1:8080
```

- `--recipes` accepts a `recipes.json` file or a directory containing it (run dir or env dir). With `--env`, stored proof URLs are rewritten to that environment's `base_url` unless `--target` overrides it.
- `replay.json` (plus `findings.json` and `metrics.json`) lands in the replay run directory. Each proof gets a status: `open` (verified again, still vulnerable), `reproduced`, `flaky`, `fixed` (positive no longer reproduces), or `skipped` (legacy recipe with no stored candidate).
- `--fail-on-open` exits `3` when any proof still reproduces (`open`, `reproduced`, or `flaky`); otherwise `0`. This is the CI gate for \"the fix actually landed\".
- Replay never rewrites the source `recipes.json`, so fixed findings stay in the regression suite and are re-checked on every build. `recipes.json` embeds captured requests (which may carry auth headers), so it is written owner-only (`0600`).

## Strix bridge (import + MCP)

Strix produces candidate findings; proofpipe grades them into proven findings. Two ways to connect them.

**1. Import a Strix run and triage it in one command.**

```bash
# import + verify + summary: "Strix reported 10 -> candidates 3 -> verified 2"
proofpipe strix --run strix_runs/<run> --base-url https://target.test --session session.json

# or the two steps separately
proofpipe import --strix strix_runs/<run> [--har captured.har] [--caido-url http://127.0.0.1:48080] --base-url https://target.test --out strix-candidates.json
proofpipe verify --input strix-candidates.json --session session.json --out runs/strix-verify
```

The importer reads `vulnerabilities.json`, infers the class from CWE/title/description (SQLi, XSS, SSRF, RCE, SSTI, XXE, NoSQLi, IDOR, authz, auth bypass), and builds the proof request with the best fidelity available:

1. **Caido exchanges (`--caido-url`, `--caido-token`)** — when Strix findings carry `http_exchange_ids`, the importer queries Caido's GraphQL API (`POST /graphql`; guest login when no token is given) and uses the referenced exchange's raw request: method, URL, query, headers, cookies, and body, including auth headers the PoC script may omit. If several exchanges are listed, it picks the one matching the finding's endpoint path and method and falls back to the first. Failed lookups become `warnings` and import continues down this list. `CAIDO_URL` / `STRIX_CAIDO_URL` and `CAIDO_TOKEN` are used as defaults; `--caido-url` must point to a reachable Caido instance (the in-sandbox sidecar is normally gone after the scan unless its port is still exposed).
2. **Captured traffic (`--har traffic.har`)** — a HAR entry with the same path is matched and its method, URL, headers, cookies, and body are used verbatim (HAR export from Burp, Chrome devtools, or Caido). `POST` endpoints with no query string default to `point: "body"`.
3. **PoC script extraction** — curl commands, browser `fetch(...)` calls, and Python `requests` calls in `poc_script_code`/`evidence` are parsed for URL, method, headers, and body. When the PoC targets the same path as the finding's endpoint, its headers/body are merged into the endpoint request.
4. **Endpoint skeleton** — method/path from `endpoint` (forms like `GET /api/x?q=1`, `/api/x?q=1`, or a URL), with the injection point taken from the first query parameter (or `body` for POST/PUT/PATCH).

`--base-url` rewrites absolute PoC/endpoint URLs onto the test target while keeping path and query. When the endpoint has no query string, the point is recovered from prose (`<name> parameter`, `` `host` query parameter ``) or, for auth bypass, from a named spoofed header (`X-Forwarded-For`, `X-Real-IP`). Findings without a supported class, an HTTP endpoint, or an injectable point are reported with reasons; `--class` and `--point` override inference, and `--payload`, `--marker`, `--other-id`, `--technique`, `--dialect`, `--delay-ms` pass contract hints through. `proofpipe strix` writes the usual `findings.json`/`metrics.json`/`recipes.json` plus `strix-triage.json` (reported/candidates/captured/skipped/verified counts and skipped findings).

**2. Let Strix agents call proofpipe live over MCP.**

Register the current binary in `~/.strix/mcp-servers.json` (preserving any other MCP servers) and verify your setup:

```bash
proofpipe setup strix        # add or update the entry (--dry-run to preview, --remove to delete)
proofpipe doctor             # check binary, Docker, Strix CLI/config, and MCP registration
```

Or run the stdio server directly:

```bash
proofpipe mcp   # stdio MCP server
```

This writes the following entry to `~/.strix/mcp-servers.json` (respects `$STRIX_MCP_CONFIG`):

```json
[
  {
    "name": "proofpipe",
    "transport": "stdio",
    "command": "/absolute/path/to/proofpipe",
    "args": ["mcp"],
    "notes": "Proves web findings with replayable PoCs (verify_candidate) and replays recipes to prove fixes landed (replay_recipes)."
  }
]
```

MCP tools (all run the full pipeline and return redacted JSON):

- `verify_candidate` — verify one candidate (`candidate` object, or shorthand `class` + `point` + `url`/`method`/`headers`/`body`, optional `hint`, `base_url`, `session` path or object, `scope`, `env`, `workers`, `timeout`, `insecure`, `proxy`, `out`, `compact`). Returns `verified`/`tier`, the finding, metrics, and the run dir. With `compact: true`, findings omit evidence/checks and recipes omit candidates to save agent context.
- `verify_candidates` — batch verify a `candidates` array; returns all findings and funnel metrics (`compact` supported).
- `replay_recipes` — re-run recipes from `recipes` path or `env` (optional `target`); returns the replay report with `all_fixed`.
- `import_strix` — convert a Strix run (`run`, optional `har`, `caido_url`/`caido_token`) into candidates; returns candidates, captured count, warnings, and skipped findings.
- `list_contracts` — supported classes, hints, injection points, check kinds, and tiers.

Strix runs inside a Docker sandbox and often reports `host.docker.internal` URLs; proofpipe runs on the host, so MCP calls rewrite `host.docker.internal` to `127.0.0.1` (and allow loopback when the original scope allowed the sandbox host). The CLI replay client also maps `host.docker.internal` at dial time, so imported candidates replay from the host without edits. Verified MCP calls are cached in memory by normalized candidates plus run arguments: a repeat call (including the `host.docker.internal` vs `127.0.0.1` spelling) returns `"cached": true` without hitting the target again.

Strix can be pointed at the MCP server for one scan with `--mcp-server proofpipe`, or excluded with `--mcp-exclude proofpipe` for a baseline scan. Run `proofpipe strix --run <run>` on either run to grade claims independently; skipped findings carry an explicit reason.

## SARIF and GitHub Actions

Every verify/replay/strix/demo run writes `findings.sarif` next to `findings.json` (SARIF 2.1.0, rules per vulnerability class, result properties with tier/point/payload/URL, and stable `proofpipe/v1` fingerprints across runs). Convert any existing run or findings file directly:

```bash
proofpipe sarif --input runs/verify --out proofpipe.sarif
proofpipe sarif --input runs/verify/findings.json --verified-only --out proofpipe.sarif
```

Levels follow severity (`critical`/`high` → `error`, `medium` → `warning`, `low`/`info` → `note`); non-verified findings stay in the SARIF with their tier and reason unless `--verified-only` is passed.

The repository ships a composite GitHub Action (`action.yml`) that builds proofpipe, runs `verify` or `strix`, writes the SARIF, uploads it to code scanning, and propagates any `fail-on-unverified` exit code after upload:

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  proof:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: jeromeskiii/proofpipe@main
        with:
          input: candidates.json
          base-url: https://staging.example.com
          fail-on-unverified: true
      # or:
      # uses: jeromeskiii/proofpipe@main
      # with:
      #   strix-run: strix_runs/<run>
      #   caido-url: http://127.0.0.1:48080
```

Action outputs include the SARIF file (`proofpipe.sarif` by default), with inputs for `env`, `session`, `har`, `caido-url`, worker/timeout/transport flags, and `extra-args` for anything else. By default the action downloads the latest release binary for the runner OS/architecture and verifies it against the release `checksums.txt`; pass `version: vX.Y.Z` to pin, or `version: source` to build from Go source instead. Release downloads use `github-token` (the caller's `github.token` by default); if the release repository is private and external to the caller repo, pass a token with read access via `github-token`.

**Releases.** Pushing a `v*` tag runs `.github/workflows/release.yml`, which tests, cross-compiles `linux`/`darwin`/`windows` binaries (`amd64` + `arm64`), writes SHA-256 checksums, and creates the GitHub release. The version is injected into `proofpipe version`, SARIF tool metadata, and the MCP server info via `-ldflags`. To cut a release:

```bash
git tag v0.3.2
git push origin v0.3.2
```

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
- `pipeline/mutate.go` - injection-point mutation (query/header/cookie/form/JSON/path) and negative-control derivation.
- `pipeline/checks.go` - declarative checks over HTTP responses, JSON paths, headers, callbacks, and state output.
- `pipeline/state.go` - server-side state probe runner.
- `pipeline/contracts_web.go` - per-class proof templates and the built-in class map.
- `pipeline/contracts_extra.go` - SSTI, XXE, NoSQLi, cross-session authz, and stored XSS planners.
- `pipeline/redact.go` - evidence header/secret redaction.
- `pipeline/sqli.go` - error-, boolean-, and time-based SQLi proof planners and payload builders.
- `pipeline/verifier.go` - dedupe, worker pool, chain execution, tiers, evidence/funnel/recipes, scope guard.
- `pipeline/chain.go` - chain planning, placeholder substitution, extraction rules, step-selection helpers.
- `pipeline/environment.go` - per-target environment loading, lifecycle hooks, health checks, session cache, recipes/runs layout.
- `pipeline/session.go` - session headers/cookies, login chains, named multi-session profiles, 401 re-login.
- `pipeline/replay.go` - recipe replay: load recipes, rewrite proof targets, report fixed/open findings.
- `pipeline/strix.go` - Strix import: class/point inference, PoC request extraction (curl/fetch/python), Caido exchange join, HAR join, target rewriting.
- `pipeline/caido.go` - Caido GraphQL client: guest/PAT auth, fetch raw `http_exchange_ids`, base64 decode and request parsing.
- `pipeline/sarif.go` - SARIF 2.1.0 export with class rules, severity levels, proof properties, and stable fingerprints.
- `pipeline/sandbox.go` - `host.docker.internal` detection and URL/request rewriting for host-side replay.
- `pipeline/har.go` - HAR and raw HTTP request import into candidates.
- `pipeline/httpclient.go` - replay client with `--insecure` and `--proxy` support.
- `pipeline/callback.go` - local callback listener for SSRF proofs.
- `pipeline/demo.go` - demo target launcher and demo candidates.
- `cmd/proofpipe/main.go` - `demo`, `import`, `env`, `verify`, `replay`, `strix`, `mcp`, `metrics`, `sarif`.
- `cmd/proofpipe/mcp.go` - MCP stdio server exposing `verify_candidate`, `verify_candidates`, `replay_recipes`, `import_strix`, `list_contracts`.
- `demo/vulnapp.py` - intentionally vulnerable target for the demo/tests.
- `demo/decoyapp.py` - mixed target with vulnerable endpoints plus safe `v2` lookalikes (escaped XSS, parameterized SQLi, allowlisted SSRF, positional shell arg, simulated timing delay) to measure scanner false positives and verification precision.
- `action.yml` - composite GitHub Action: download/run proofpipe, verify or triage Strix runs, write SARIF, upload to code scanning.
- `.github/workflows/release.yml` - tag-triggered cross-platform builds, checksums, and GitHub release.
- `.github/workflows/ci.yml` - `go vet`, `go test -race`, and a demo smoke run.
- `.coderabbit.yaml` - quiet CodeRabbit starter plus six warning-mode custom pre-merge checks.

## Deliberately next

- Browser-verified XSS (headless browser execution) for the strongest reflected/stored proof.
- More contract packs (CSRF, LDAP/XPath, SSRF redirect/cloud metadata) and richer response diffs.
- Secret-manager lookup instead of process environment interpolation.
- Proof throughput per dollar and release packaging/versioning.
