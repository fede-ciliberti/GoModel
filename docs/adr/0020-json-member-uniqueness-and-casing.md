# ADR-0020: JSON Member Uniqueness and Canonical Casing

## Status

Accepted. Native decision routes (`/v1beta/decisions`, `/v1/decisions`,
`/v1/systemone*`) and `core.FoldJSONKey` are implemented (#1921); unified
ingress validation, `UnknownJSONFields` enforcement, decision `questions`
value-object checks, and removal of legacy duplicate-folding helpers land in
follow-up pull requests.

## Context

RFC 8259 §4 states that member names within a JSON object *SHOULD* be unique
and leaves duplicate-member behavior undefined (first wins, last wins, or
reject). I-JSON (RFC 7493 §2.1) forbids duplicate member names outright.

GoModel routes each request across multiple JSON parsers (ADR-0015) and
heterogeneous upstream implementations that disagree on **both** duplicate
precedence and letter case:

| Parser / Layer | Duplicate member | Member-name matching |
|---|---|---|
| `goccy/go-json` and `encoding/json` struct decode | Last wins | `unicode.SimpleFold` (`strings.EqualFold`, including non-ASCII peers such as `ſ` U+017F → `s` and `K` U+212A → `k`) |
| `goccy/go-json` and `encoding/json` map decode | Last wins | Exact unescaped code points |
| `tidwall/gjson` path query (`Get`) | First wins | Exact unescaped code points |
| `core.UnknownJSONFields` (`extractUnknownJSONFieldsSet`) | Preserves all | Exact unescaped code points (retaining re-cased spellings of typed fields in `ExtraFields`) |
| Upstream provider APIs (Python, Node, Rust, Java, Go) | Varies | Mostly exact case; Go-based upstreams fold |

When GoModel checks model access, `user_path` ceilings, prompt guardrails, or
cache keys with one parser and forwards or decodes with another, ambiguous JSON
creates CWE-436 parser differentials (`GHSA-hmv5-g6p2-8hxq`).

Because earlier ADRs treated raw JSON preservation (ADR-0002) and unknown-field
forwarding (ADR-0011) as unconditional, the codebase accumulated three
incompatible answers to the same malformed input:

1. **Reject (`400`)** on `/v1/*decisions`, `/v1/systemone*`, and `/v1/batches`
   item validation.
2. **Reject only duplicate `model` (`400`)** on `/p/*` passthrough
   (`modelAmbiguous`), leaving duplicate `stream`, `max_tokens`, `messages`, or
   `tools` untouched.
3. **Silently fold and rewrite** on native `/v1/messages` and translated
   ceilings (`withSingleLimits`, `lowestTokenLimit`, `UnknownJSONFields.LookupAll`,
   `UnknownJSONFields.Respelled`, `requested.unsettledOff`), plus a verbatim
   body-hash fallback in `semanticCacheMiddleware` (ADR-0006).

Standard map/object serializers (`json.Marshal` on maps or structs with unique
tags, `JSON.stringify` on JS objects, `json.dumps` on Python `dict`) do not emit
duplicate keys in a single JSON object, and schema-typed client SDKs emit wire
schema fields in their canonical case rather than `MAX_TOKENS` or `\u017ftate`.
Postel's Law applies to **unambiguous** dialect differences such as accepting
`max_tokens` where an upstream expects `max_completion_tokens` (ADR-0011 Rule
3), not to syntax whose meaning changes across parsers (RFC 9413).

## Decision

### 1. Reject ambiguous JSON members with `400` instead of folding

GoModel rejects JSON request payloads containing duplicate or case-ambiguous
members with HTTP `400` (using the endpoint's error envelope per ADR-0007 and
ADR-0017) and a clear client-facing reason (Section 3), before routing
authorization, ceilings, guardrails, response caching, or upstream dispatch act
on the body.

Reconciling or folding duplicate or re-cased request members (`withSingleLimits`,
`lowestTokenLimit`, `LookupAll`, `Respelled`, `unsettledOff`) is retired in
favor of rejection.

### 2. Two scopes: exact uniqueness everywhere, folded uniqueness on schema objects

Validation distinguishes **exact duplicate keys** (never valid JSON object
semantics) from **case-folded collisions** (dangerous on schema/control objects
decoded into Go structs, legitimate inside user-keyed dictionaries):

1. **Exact duplicate member names — rejected at every object depth on every JSON
   route.** No JSON object in an inbound request body may contain two identical
   unescaped member names (so `"model"` and `"mo\u0064el"` collide, while `"id"`
   and `"ID"` do not). JSON encoded inside a string scalar — such as tool-call
   `function.arguments` (`"{\"a\":1}"`), which is often replayed model output —
   is a string value at the request JSON layer and is outside this check so
   multi-turn conversations are not broken by model-emitted argument strings.
2. **Protocol and control objects — `core.FoldJSONKey` uniqueness and canonical
   wire casing.** On any JSON object whose keys represent wire schema or
   gateway-inspected controls (top-level request objects across all JSON routes
   including `/p/*`; decoded request structs such as `ChatRequest`,
   `ResponsesRequest`, `Message`, content parts, tool definitions, and Anthropic
   `/v1/messages` `metadata` which carries typed `user_id`; raw or `extra_body`
   control objects such as `thinking`, `reasoning`, `output_config`,
   `stream_options`, and `chat_template_kwargs`; native `/v1/messages`,
   `/v1/*decisions`, `/v1/systemone*`, and `/v1/*batches` protocol envelopes,
   including each question definition object inside `questions`):
   - No two sibling members may share the same `core.FoldJSONKey`
     (`unicode.SimpleFold` equivalence class).
   - Known schema and control fields must appear in their canonical wire casing
     (`"max_tokens"`, not `"MAX_TOKENS"`, `"Max_Tokens"`, or `"\u017ftate"`).
   - Unknown vendor extension fields (ADR-0011 Rule 1) keep whatever single
     casing the caller sent (for example `"include_reasoning"` or a camelCase
     vendor extension), provided no sibling key collides with it under
     `core.FoldJSONKey` and it does not shadow a known schema field.
3. **Opaque user-keyed dictionaries — exact uniqueness only; caller casing
   preserved.** Inside JSON objects whose keys are user data rather than wire
   schema (OpenAI/Responses arbitrary key-value `metadata`, tool JSON Schema
   `properties` / `$defs` / `patternProperties`, System One structured `state`
   records, outer question names in `questions`, and option/score keys in
   `criteria`), sibling keys differing only in case (`{"id": ..., "ID": ...}`,
   `{"Type": "VIP"}`) remain valid and preserve their exact bytes. Where a
   dictionary maps user-chosen names to protocol objects (as `questions` maps
   caller question IDs to question definitions), the outer map keys are exempt
   from case folding while each value object is still validated as a protocol
   object.

### 3. Clear, actionable `400` error reasons for invalid JSON

Whenever GoModel rejects a request because its JSON body is malformed, has the
wrong shape or field type, or violates Section 2, the `400` response must state
**why** in plain client-facing terms (extending `core.NewInvalidRequestBodyError`
in `internal/core/json_errors.go`) and render in the endpoint's native error
envelope (OpenAI `invalid_request_error` with `param`, Anthropic
`invalid_request_error` per ADR-0007, Gemini `INVALID_ARGUMENT` per ADR-0017):

| Rejection reason | Required message details | `param` (when supported by envelope) |
|---|---|---|
| **Empty or non-object root** | State whether the body is empty (`"invalid request body: request body is empty"`) or not a JSON object (`"invalid request body: request body must be a JSON object"`). | omitted |
| **Malformed JSON, truncation, or trailing data** | State whether the document ended unexpectedly (truncated), failed syntax at a byte offset (`"invalid request body: request body is not valid JSON at byte <N>"`), or contains trailing data after the root object. Never leak Go struct/type names or internal decoder wording such as `"json: slice unexpected end of JSON input"`. | omitted |
| **Wrong JSON type for a member** | Name the member path and expected JSON type (for example `"invalid request body: messages[0].role: must be a string"`). | member path (`"messages[0].role"`) |
| **Exact duplicate member** | State that the member is repeated, include its member name or path, and instruct the caller to send each member once (for example `"request body repeats the member \"max_tokens\"; send each member once"`). | member path (`"max_tokens"`, `"messages[0].role"`) |
| **Case-folded / `unicode.SimpleFold` collision** | Name both colliding spellings so the caller can see why two visually distinct keys conflicted (for example `"request body contains case-ambiguous members \"max_tokens\" and \"MAX_TOKENS\"; send each member once"`). | canonical or first member path |
| **Non-canonical casing of a known field** | Name both the rejected spelling and the canonical wire name (for example `"request body uses non-canonical member \"Max_Tokens\"; use \"max_tokens\""`). | canonical member path (`"max_tokens"`) |

Error messages must report only member names/paths, expected JSON types or
canonical field names, and byte offsets — never raw request values, credentials,
or unbounded payload excerpts.

### 4. Hot-path allocation discipline

`/v1/chat/completions` and `/v1/responses` run under strict allocation guards
(`tests/perf/hotpath_test.go`). Enforcement uses two mechanisms that allocate
**`0 B/op` and `0 allocs/op`** on standard request shapes:

1. **Deep RFC 7493 exact-duplicate validation via `encoding/json/jsontext`.**
   Go's standard `jsontext.Value(body).IsValid(jsontext.AllowInvalidUTF8(true))`
   pools its internal buffered decoder and `objectNamespace` buffers (`<= 64`
   members and `<= 1 KiB` of unquoted member names per object), scanning
   standard chat payloads in ~0.6 µs (`0 B/op`, `0 allocs/op`) and 10 MB base64
   multimodal payloads at ~1.9 GB/s (`0 allocs/op`); only objects exceeding
   `jsontext`'s inline namespace threshold spill to a temporary lookup map, and
   only when `IsValid` returns `false` does the cold error path allocate a
   `jsontext.Decoder` to extract the syntax offset or `jsontext.ErrDuplicateName`
   path (`JSONPointer`).
2. **In-place `core.FoldJSONKey` checks on protocol objects (`0 allocs/op` up to
   inline key threshold).**
   - At JSON ingress (selector/body inspection, including `/p/*`), top-level
     member names are checked for `core.FoldJSONKey` collisions using a fixed
     stack buffer (`[24]string`, spilling to a map only when an object exceeds
     24 top-level members), replacing `/p/*`'s `model`-only `modelAmbiguous`
     special case.
   - On translated routes, `UnknownJSONFields` extraction already walks every
     decoded struct object in place (`parseJSONInPlace`, `0 allocs/op` when no
     unknown extras are present). Extending that walk with a precomputed folded
     known-field set rejects both `FoldJSONKey` sibling collisions and re-cased
     shadows of known struct fields with zero extra passes over large
     `messages` arrays.
   - On raw-forwarded or dual-parsed routes with nested protocol controls
     (native `/v1/messages`, `/v1/*decisions`, `/v1/systemone*`, `/v1/*batches`),
     targeted linear walks enforce `FoldJSONKey` uniqueness and canonical names
     on protocol/control objects (including each question object in `questions`
     and `/v1/messages` `metadata`) while leaving user-dictionary keys
     (`criteria`, structured `state` records) case-preserving.

### 5. `RequestSnapshot` remains immutable within capture bounds

Per ADR-0002, `RequestSnapshot` is never mutated and retains the raw inbound
bytes up to `requestlog.MaxBodyCapture` (marking larger bodies
`BodyNotCaptured`) so request logs reflect what arrived over the wire when a
`400` is returned. Preserving raw bytes in the snapshot does not authorize
forwarding ambiguous JSON upstream.

## Simplifications and Amendments to Existing ADRs

Adopting a single rejection rule amends five existing ADRs and lets follow-up
PRs delete the reconciliation paths built around permissive duplicate handling:

- **ADR-0002 (Ingress Frame and Semantic Envelope):** Clarify that immutable raw
  capture in `RequestSnapshot` serves audit and unambiguous passthrough; JSON
  bodies failing member uniqueness are rejected rather than forwarded.
- **ADR-0006 (Semantic Response Cache):** Once unified ingress validation lands,
  `params_hash` no longer relies on ingress allowing duplicate top-level members
  (retaining its verbatim fallback only as defense in depth).
- **ADR-0007 (Anthropic Messages API Ingress):** Document the native Anthropic
  forwarding fast path (`dispatchMessagesNative`), clarify signed thinking
  replay, and replace duplicate-limit folding (`withSingleLimits`,
  `lowestTokenLimit`) with `400` rejection.
- **ADR-0011 (Field Forwarding on Translated Paths):** Carve duplicate members
  and re-cased/`SimpleFold` shadows of known schema fields out of Rule 1 and
  `/p/*` passthrough.
- **ADR-0015 (JSON Library Policy):** Sanction `encoding/json/jsontext` for
  RFC 7493 validation and linear `O(N)` token scanning, and forbid combining
  `gjson` / byte-splicing with `goccy/go-json` struct decoding unless member
  uniqueness under `core.FoldJSONKey` holds first.
- **Codebase cleanup (follow-up PRs):** Unify `extractUnknownJSONFieldsSet` and
  `extractUnknownJSONFieldsFold`; retire `withSingleLimits`, `withSingleMember`,
  `UnknownJSONFields.LookupAll`, `UnknownJSONFields.Respelled`,
  `requested.unsettledOff`, duplicate `foldName`, and `modelAmbiguous`.

## Consequences

### Positive

- **Eliminates an entire CWE-436 bug class:** Routing allowlists, `user_path`
  ceilings, guardrails, response caches, and upstreams always see the same
  member values.
- **Actionable client diagnostics:** Callers sending broken or ambiguous JSON
  receive an explicit `400` naming the exact syntax problem, offending member
  path, colliding keys, or expected canonical spelling.
- **One predictable contract across every endpoint:** `/v1/chat/completions`,
  `/v1/responses`, `/v1/messages`, `/v1beta/*`, `/v1/*decisions`,
  `/v1/systemone*`, `/v1/*batches`, and `/p/*` converge on `400` rejection.
- **Hot-path performance preserved:** Standard chat and Responses requests add
  `0 allocs/op` and sub-microsecond work.
- **Substantial code deletion:** Retires ~500 lines of duplicate-folding,
  lowest-limit picking, and multi-occurrence scanning across `internal/core`,
  `internal/gateway`, `internal/requestparams`, `internal/providers`, and
  `internal/server`.

### Negative

- **Stricter than raw RFC 8259 on broken hand-crafted payloads:** Callers that
  concatenate raw JSON strings with duplicate keys or send `MAX_TOKENS` instead
  of `max_tokens` receive `400` (with an explicit message naming the canonical
  field) instead of silent folding. Standard JSON serializers and supported AI
  SDKs are unaffected.
- **Full-body scan on large JSON requests:** A 10 MB base64 JSON body pays ~5.5 ms
  for `jsontext.Value.IsValid`, negligible beside network transfer and model
  inference latency.
