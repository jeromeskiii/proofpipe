# proofpipe

Web proof pipeline. It turns a candidate web finding (captured HTTP request + class + injection point) into a machine-checkable proof: positive PoC replayed twice plus a negative control, with tiered findings, evidence, funnel metrics, and reusable recipes.

This is the first working slice of the harness: the verification gate, not the whole control plane.

## Run it

```bash
go test ./...
go run ./cmd/proofpipe demo --out runs/demo
```

`demo` starts `demo/vulnapp.py` (stdlib Python + sqlite), runs all six web contracts against it, and writes `findings.json`, `metrics.json`, and `recipes.json`.

Expected demo funnel: `candidates=6 verified=6 reproduced=0 flaky=0 unverified=0`.

## The pipeline

1. **Contract plans the proof.** For the candidate's class, a template mutates the captured request at the injection point to build the positive PoC, derives the negative control from the original request (trigger removed), and attaches declarative checks.
2. **Positive PoC runs twice.** Both runs must pass the positive checks.
   - 0/2 pass -> `candidate` (not proven)
   - 1/2 pass -> `flaky`
3. **Negative control runs only after the positive repeats.** The same request without the exploit trigger must not exhibit the effect.
   - control clean -> `verified`
   - control also shows the effect -> `reproduced` (demoted, counted as a control failure)
4. **Dedupe before proving.** Same class + scheme/host/path + injection point collapses to one proof.
5. **Outputs.** Every replay's request/response is stored as evidence in `findings.json`; funnel stats go to `metrics.json`; verified proofs are remembered in `recipes.json` keyed by class/stack/point/payload.

## Web contracts (v1)

| Class | Default positive payload | Positive check | Negative control |
| --- | --- | --- | --- |
| `sqli` | `'` (override `hint.payload`) | SQL error regex in body | original request, no SQL error |
| `xss` | `<svg/onload=alert(1)>` | 200 + raw payload in body | original request, payload absent |
| `ssrf` | callback URL `http://127.0.0.1:<port>/cb/<token>` | callback hit during replay | original request, no new callback |
| `idor` | `hint.other_id` | 200 body contains `hint.marker` | original object, marker absent |
| `auth_bypass` | `127.0.0.1` on `header:X-Forwarded-For` | 200 + `hint.marker` | header removed, marker absent / 401-403 |
| `rce` | `127.0.0.1;id` | body contains `uid=` | original request, marker absent |

Injection points: `query:<name>`, `header:<name>`, `body:<field>` (form-encoded), `path`.

SSRF callback checks are scoped per replay using a callback log mark, so a positive hit never contaminates the negative control.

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
- `pipeline/verifier.go` - dedupe, worker pool, tiers, evidence/funnel/recipes.
- `pipeline/callback.go` - local callback listener for SSRF proofs.
- `pipeline/demo.go` - demo target launcher and demo candidates.
- `cmd/proofpipe/main.go` - `demo`, `verify`, `metrics`.
- `demo/vulnapp.py` - intentionally vulnerable target for the demo/tests.

## Deliberately next

- Auth sessions/cookies and multi-request PoC chains.
- Reusable per-target environments: seeded data, cached sessions, snapshot/restore, warm pool.
- More payloads per class (boolean/time-blind SQLi, stored XSS) and an LLM verifier fallback only for novel classes.
- Persistent recipe library across runs (`--recipes`) and proof throughput per dollar.
- Control assertions on server-side state (DB rows, logs) where available.
