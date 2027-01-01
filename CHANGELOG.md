# Changelog

## [0.6.1] - 2027-01-01

0.6.1 fixes two cases where a failing or slow fact backend could let a grant through a custom policy. Upgrade if you write your own `VetoPolicy`, or use a custom `Policy` under `not()`. No API changes are needed, but the quick start pins an exact version, so a manifest copied from it needs `=0.6.0` changed to `=0.6.1`.

If you cannot upgrade yet, return the first result you build after loading a fact, and return `ctx.veto_indeterminate(...)` when a load times out.

### Security

- A policy that consulted an unavailable fact could still end as an ordinary
  abstention or veto pass, so an outage could let a grant through a veto or
  through `not()`. Two cases now produce `Indeterminate`:
  - a result helper such as `ctx.pass` or `ctx.not_applicable` was called more
    than once after the failure, and the policy returned a later result. Only
    the first one carried the failure.
  - the load was dropped before it finished, for example by a timeout around
    `ctx.fact`. It is now recorded as a cancelled load.

  Policies written this way can return `Indeterminate` during an outage where
  they used to return a grant or a denial. Racing two `ctx.fact` calls records
  the one that is dropped, so load alternatives inside a `FactSource`.
- `EvalTrace::format` and the `Display` output of decisions, errors and fact
  provenance escape control, line-separator and bidirectional characters, so
  request data in a reason or fact key cannot forge lines in a text log.
  Serialized output is unchanged.

### Added

- Decision records. `PermissionChecker::with_audit_sink` installs an
  `AuditSink`, which receives a `DecisionRecord` for every item the checker
  decides: an ID, the time, the checker name, the subject, action, resource and
  optional context, the outcome, and the full evaluation. The sink's `describe`
  method chooses what is recorded about the request, so redaction stays with the
  application. `EvalTrace::decision_id` returns the ID to the caller. Without a
  sink, results and serialized output are unchanged.
- `with_security_rule` on `AndPolicy`, `OrPolicy`, `NotPolicy`, `AllOfVeto` and
  `AnyOfVeto`.

### Changed

- Policies inside a combinator now emit their own `gatehouse::security` event
  with their own security-rule metadata, which used to be lost. These events
  carry a new `policy.parent` field naming the combinator. The field is declared
  on every event but has a value only on these, so a consumer that wants the
  previous events should keep those where `policy.parent` has no value. One
  decision can still emit several such events, one per registered policy that
  ran; count `DecisionRecord`s to count decisions. As with
  any policy event, `event.outcome` is that policy's own result: a policy inside
  `not()` can report `success` while the combined rule does not grant.

## [0.6.0] - 2026-10-30

Gatehouse is an in-process authorization library for Rust. You write policies as Rust code, register them on a `PermissionChecker`, and ask whether a subject may perform an action on a resource. There is no policy language, server or sidecar, and Gatehouse does not store your users, roles or relationships: it asks for them per request, through code you provide.

0.6.0 changes what an answer can be. Grants and vetoes are separate types, a failure to load the data a decision needs is reported as `Indeterminate` instead of as a denial, and audit output names the policy that decided without exposing backend error text. It is a breaking release: follow [MIGRATION.md](https://github.com/thepartly/gatehouse/blob/v0.6.0/MIGRATION.md) to upgrade from 0.5.1, and read [Upgrading from 0.5.1](#upgrading-from-051) below before deploying. Rust 1.82 remains the minimum supported version. If you are on a 0.6.0 prerelease, 0.6.0 has the same API as 0.6.0-alpha.3.

### At a glance

- **Deny overrides, default deny.** Vetoes (`VetoPolicy`, registered with `add_veto`) run before grants (`Policy`, registered with `add_policy`). A definite veto denies; otherwise any grant allows; no grant means deny. The types stop a grant policy from vetoing and a veto policy from granting.
- **Three outcomes.** `AccessEvaluation` is `Granted`, `Denied` or `Indeterminate`. `Indeterminate` means a policy that mattered could not be evaluated, usually because a fact backend failed, and it never grants. `BoundEvaluator::authorize` and `into_result()` keep the distinction in `AccessError`, so a handler can return 403 for a denial and 503 for an outage.
- **Request-scoped facts.** Policies read backend data with `ctx.fact(...)`. An `EvaluationSession` batches loads through your `FactSource`, deduplicates and caches them for the request, and records each fact a decision consulted.
- **Strict list endpoints.** `try_filter`, `try_filter_by` and `try_lookup_page` return only authorized items and fail, with every original item and decision attached, if any item is indeterminate.
- **Audit trail.** Every decision carries a trace naming the policy that decided and the facts it consulted. The `serde` feature serializes it, and the default `tracing` feature emits spans and security events.

```rust
let mut checker = PermissionChecker::<Documents>::new();
checker.add_policy(
    PolicyBuilder::<Documents>::new("Owner")
        .when(|user, _action, document, _context| user.id == document.owner_id)
        .build(),
);
checker.add_veto(
    PolicyBuilder::<Documents>::new("Suspended")
        .subjects(|user| user.suspended)
        .build_veto(),
);

let session = EvaluationSession::empty();
let bound = checker.bind(&session, &user, &Read, &());
match bound.authorize(&document).await {
    Ok(()) => { /* allowed */ }
    Err(AccessError::Denied { .. }) => { /* 403 */ }
    Err(_) => { /* 503: authorization could not be decided */ }
}
let visible = bound.try_filter(documents).await?;
```

Start with the [README quick start](https://github.com/thepartly/gatehouse/blob/v0.6.0/README.md#quick-start), then the [examples](https://github.com/thepartly/gatehouse/tree/v0.6.0/examples). API documentation is on [docs.rs](https://docs.rs/gatehouse/0.6.0).

### Upgrading from 0.5.1

Fix the compile errors first, then review the behaviour changes below: they compile unchanged and alter authorization results, audit output or telemetry. Two of them close paths that granted access during a backend outage, so expect 5xx responses where an outage used to produce a 200.

#### Behaviour changes the compiler will not report

- **Outages are `Indeterminate`, not `Denied`.** A failed fact load, or a custom `evaluate_batch` that returns the wrong number of results, now produces `AccessEvaluation::Indeterminate`. `AccessEvaluation` was already `#[non_exhaustive]`, so an existing `match` has a wildcard arm and still compiles; that arm now receives outages. Add an `Indeterminate` arm, or use `authorize` or `into_result()` and map `AccessError::Indeterminate` to a 5xx. `to_result` still sends both outcomes to one error, `assert_denied()` now panics on an indeterminate evaluation (use `assert_indeterminate()`), and serialized output gains an indeterminate variant. A definite veto still wins over an outage, an unresolved veto blocks every grant, and an independent grant still succeeds when another grant policy failed. `RebacPolicy` still abstains on `Found(false)` and `Missing`.
- **Two outage paths now fail closed.** In 0.5.1 a failed load inside a policy looked like an abstention, so `member.and(blocked.not())` granted access when the `blocked` lookup failed, and a forbid policy whose data source failed let the grant through. Both are now `Indeterminate`. This applies to facts loaded through `ctx.fact`, `ctx.facts`, `ctx.facts_by` and `RebacPolicy`. A policy that reads the raw session keeps the 0.5.1 behaviour: the mechanical rename from `ctx.session` to `ctx.session()` preserves both paths, so load with `ctx.fact(...)` instead, or return `ctx.indeterminate(...)` (grants) or `ctx.veto_indeterminate(...)` (vetoes) on `FactLoadResult::Error`.
- **Builder predicates combine with AND.** Repeated `subjects`, `actions`, `resources`, `context` and `when` calls used to keep only the last predicate; now all must match. A grant can only get narrower, but a veto fires less often, so a veto built with a repeated setter can permit requests it used to block. Keep only the final call to preserve the old behaviour, and express alternatives with `PolicyExt::or` (grants) or `VetoPolicyExt::any_of` (vetoes). Scalar evaluation also runs context predicates before resource predicates, and an empty batch runs no predicates.
- **Decisions name the deciding policy.** `OrPolicy`, `AnyOfVeto` and delegates credit their first deciding child; `AndPolicy`, `NotPolicy` and `AllOfVeto` credit themselves. A grant through `a.or(b)` used to report `OrPolicy` and now reports `a` or `b`, with that policy's reason. This changes `granted_policy_type`, `assert_granted_by`, the `Granted` display, the serialized `policy_type` and the evaluation span's `policy.type`. Per-policy `gatehouse::security` events still name the registered policy. Give a combinator a stable name with `.named(...)`, and use `grant_path()` and `forbidden_path()` for the full route.
- **Backend error text stays out of audit output.** An error built with `FactLoadError::backend` records the placeholder `backend error (message withheld from audit output)` in provenance, traces and serialized output, and `RebacPolicy` reasons name the failure class instead of quoting the error. Use `backend_message` or `backend_with_message(message, source)` to record text you wrote; the source error stays available through `Error::source`.
- **Outage telemetry differs.** An outage sets the evaluation span's `outcome` to `indeterminate` (it was `denied`) and a security event's `event.outcome` to `unknown` (it was `failure`). Batch spans gain `indeterminate_count`, and `denied_count` no longer includes outages. `policy.effect` is `allow` or `deny`. Alerts that count denials or failures will stop seeing outages.
- **`default-features = false` now removes `tracing`.** In 0.5.1 `tracing` was always compiled in. It is now a default feature, so a dependency declared with `default-features = false` loses spans, security events and contract warnings unless it also enables `tracing`. Decisions, traces and provenance are unaffected.
- **Oversized lookup pages are rejected.** A `LookupSource` that returns more IDs than the requested limit now fails with `LookupPageTooLarge` before hydration or authorization, instead of authorizing the whole page.
- **The old list names still drop outages silently.** `filter`, `filter_by` and `lookup_page` behave as before, omitting indeterminate items along with denials, but are deprecated. Move to the `try_` methods, or to `filter_lossy`, `filter_by_lossy` and `lookup_page_lossy` where dropping them is intended.

#### Changes that fail to compile

- **Grants and vetoes are separate types.** `Policy::evaluate` and `evaluate_batch` return `GrantResult` and `Vec<GrantResult>`. `Effect`, `Policy::effect`, `add_forbid_policy` and `PolicyBuilder::forbid` are removed: replace `.forbid().build()` with `.build_veto()` and register it with `add_veto`. Hand-written vetoes implement `VetoPolicy` and return `VetoResult`, and a custom policy that both granted and vetoed must be split in two.
- **Combinators and delegation.** `AndPolicy`, `OrPolicy` and `NotPolicy` accept grant policies only; compose vetoes with `AllOfVeto`, `AnyOfVeto` and `VetoPolicyExt`. `DelegatingPolicy` no longer implements `Policy`; register it with `add_delegate`, which installs its grants and vetoes together.
- **Builder.** `build` and `build_veto` need at least one predicate; write `allow_all()` or `forbid_all()` for a policy that applies to every request. A helper that returns a builder after adding a predicate returns `PolicyBuilder<D, Conditional>`.
- **Audit types.** `PolicyEvalResult` can no longer be returned from a policy or converted into a policy result. `Combined` has `decision` instead of `outcome`, plus `provenance`, and there is a new `Decision` enum with an indeterminate value. `FactProvenance` gains `error_kind`; prefer `FactProvenance::from_load_result` to struct literals.
- **Contexts.** `EvalCtx` and `BatchEvalCtx` are built with `EvalCtx::new` and `BatchEvalCtx::new`, and the raw session is read with `session()`. When you call a policy directly, pass its result through `ctx.finish(...)`.
- **Decisions are sealed.** The variants of `AccessEvaluation` and `AccessError`, and the `FilterError` and `LookupAuthorizedPage` structs, can be read and matched but not constructed outside the crate. Struct patterns on the variants need `..`; tests should get a decision from a `PermissionChecker`.
- **Bounds.** `FactKey` requires `Debug` and provides `render()`. `RelationshipQuery` requires `Debug` on IDs and relations and `Display` on relations.
- **Lookup errors.** `LookupAuthorizedError` has a third type parameter, `Resource`, defaulting to `()`, and new `Evaluation` and `LookupPageTooLarge` variants.
- **New warnings.** `AccessEvaluation`, `GrantResult`, `VetoResult` and awaited evaluations are `#[must_use]`, and the old list names are deprecated, so builds that deny warnings need these addressed.

### Added

- `BoundEvaluator::authorize` and `AccessEvaluation::into_result`, which return `Result<(), AccessError>` and keep a denial and an indeterminate outcome apart, each with its reason, trace and fact errors.
- `try_filter`, `try_filter_by` and `try_lookup_page`, and `filter_lossy`, `filter_by_lossy` and `lookup_page_lossy`.
- Recording contexts (`EvalCtx::fact` and `facts`, `BatchEvalCtx::facts_by` and `fact`, `record`, `finish`) that attach consulted facts to the audit trail, and `FactLoadErrorKind` with `FactLoadError::kind`.
- `PolicyBuilder::allow_all` and `forbid_all`, and `AccessEvaluation::grant_path`, `forbidden_path` and `is_indeterminate`.
- `.named(...)` on `AndPolicy`, `OrPolicy`, `NotPolicy`, `AllOfVeto` and `AnyOfVeto`.
- `FactLoadError::backend_with_message` and `audit_detail`, and `Error::source` on `FactLoadError`.
- A runnable quick start in the README, checked in CI against the packaged crate.

### Changed

- Loading facts in chunks is linear in the number of keys; it was quadratic.

### Deprecated

- `AccessEvaluation::denied_due_to_fact_load_error`, planned for removal in 0.7. Use `is_indeterminate()` or `into_result()`, and `fact_load_errors()` for diagnostics.
- `filter`, `filter_by` and `lookup_page`, which remain aliases of their `_lossy` counterparts.

### Fixed

- `EvaluationSession::shared_empty()` no longer retains fact state or cache entries when facts are read from it by mistake.

### Security

- A `NotPolicy` over a failed lookup, and a veto whose data source failed, granted access during an outage in 0.5.1. Both now fail closed when facts are loaded through the recording contexts.
- Backend error messages, which can quote row values, no longer reach traces, logs or serialized audit output.

### Verification

- The library is `#![forbid(unsafe_code)]`. Its runtime dependencies are `async-trait` and `futures-channel`, plus `tracing` (default) and `serde` (optional).
- Decision semantics are covered by property tests, compile-fail tests for the grant and veto boundary, and loom tests for concurrent fact loading. Pull requests run mutation testing over the evaluator, combinators, decision attribution and audit redaction.
- CI checks Rust 1.82, runs the examples and the README quick start, and runs the PostgreSQL example against a live database. Releases publish from CI through crates.io Trusted Publishing after `cargo audit` passes.

Design background: [#58](https://github.com/thepartly/gatehouse/issues/58), [#61](https://github.com/thepartly/gatehouse/issues/61), [#62](https://github.com/thepartly/gatehouse/issues/62), [#63](https://github.com/thepartly/gatehouse/issues/63), [#67](https://github.com/thepartly/gatehouse/issues/67). Full diff: [v0.5.1...v0.6.0](https://github.com/thepartly/gatehouse/compare/v0.5.1...v0.6.0).

## [0.6.0-alpha.3] - 2026-09-28

This prerelease settles what Gatehouse's audit output promises. Decisions now
name the policy that decided them, decision types can no longer be built
outside the crate, and backend error messages no longer reach audit output.
All three are breaking; see
[MIGRATION.md](https://github.com/thepartly/gatehouse/blob/v0.6.0-alpha.3/MIGRATION.md#changes-in-060-alpha3) for upgrade steps.

### Changed

- **Breaking:** grants and vetoes are credited to the policy that decided
  them, under one rule. `OrPolicy`, `AnyOfVeto`, delegates, and custom
  `GrantResult::any` results pass the decision up from their first deciding
  child. `AndPolicy`, `NotPolicy`, and `AllOfVeto` decide as a whole and are
  credited themselves. Previously a grant named the registered policy (for
  example `"OrPolicy"` or the delegate), and `forbidden_by` named the first
  child of an `AllOfVeto` even though every child had to forbid. Affected
  outputs:
  - `granted_policy_type`, `forbidden_by`, `assert_granted_by`, and
    `assert_forbidden_by`;
  - the `Granted` reason and the `Forbidden by ...` denial reason;
  - the serialized `AccessEvaluation` `policy_type`;
  - the `policy.type` field recorded on the evaluation span. Per-policy
    `gatehouse::security` events still name the registered policy.
- **Breaking:** the variants of `AccessEvaluation` and `AccessError`, and the
  `FilterError` and `LookupAuthorizedPage` structs, are `#[non_exhaustive]`.
  Code outside the crate can read and match them but not construct them, so
  every such value comes from a checker evaluation, and fields can be added
  later without another breaking change. Struct patterns on the enum variants
  need `..`.

### Added

- `.named(...)` on `AndPolicy`, `OrPolicy`, `NotPolicy`, `AllOfVeto`, and
  `AnyOfVeto` replaces the fixed type name in the combinator's audit-tree
  node, attribution paths, and telemetry. A named `AndPolicy`, `NotPolicy`, or
  `AllOfVeto` is what `granted_policy_type` or `forbidden_by` reports.
- `AccessEvaluation::grant_path` and `AccessEvaluation::forbidden_path` list
  the policies a decision passed through, from the registered policy to the
  one that decided. Use them to recover the delegate or combinator name that
  attribution no longer reports.
- `FactLoadError::backend_with_message(message, source)` records an
  audit-safe message and keeps the source error for logging.
  `FactLoadError::audit_detail` returns the text recorded in provenance, and
  `FactLoadError` implements `Error::source`.

### Fixed

- `PolicyBuilder::build_veto` treats a predicate that cannot be evaluated as
  indeterminate, blocking grants, rather than passing. This was latent:
  builder predicates return `bool`.
- The Actix example's collaborator rule now uses the author's draft window.
  Before, a collaborator could edit published posts and drafts older than 30
  days, which the author is refused.

### Security

- **Breaking:** `FactProvenance::from_load_result` no longer copies a backend
  error's message into `detail`, where it reached traces, logs, and serialized
  audit output; database errors can quote row values. An error built with
  `FactLoadError::backend` now records the placeholder
  `backend error (message withheld from audit output)`. Errors built with
  `backend_message` or `backend_with_message` record their caller-authored
  message, including through a nested `FactLoadError`. The PostgreSQL example
  now uses `backend_with_message`.

### Development

- The diff-scoped mutation gate also covers `src/results.rs` (attribution)
  and `src/facts.rs` (redaction).

## [0.6.0-alpha.2] - 2026-09-20

### Added

- Explicit `filter_lossy`, `filter_by_lossy`, and `lookup_page_lossy` methods;
  ambiguous names are deprecated aliases with unchanged semantics.
- A runnable README quick start, verified as a separate public-API consumer.

- PostgreSQL bulk-ordering and temporary-fixture isolation tests, executable
  example smoke checks in CI, and a distinct-key `facts_by` batching scenario.
- `BoundEvaluator::authorize` returns `Result<(), AccessError>` for enforcement
  with `?`. `AccessEvaluation`, `GrantResult`, and `VetoResult` now warn when unused.
  Discarding awaited `BoundEvaluator::evaluate` / `evaluate_by` results also warns.
- `PolicyBuilder::allow_all` and `PolicyBuilder::forbid_all` build an
  unconditional grant policy and an unconditional veto policy. Unconditional
  authority is now written out at the call site instead of being implied by an
  empty builder.
- `Unconditional` and `Conditional` builder states and the sealed
  `BuilderState` trait. A builder starts out `Unconditional`; the first
  predicate moves it to `Conditional`, the only state that has `build` and
  `build_veto`.
- Builder contract coverage in library unit tests, selected with `--lib` by
  the diff-scoped mutation gate, which now includes `src/builder.rs` and
  validates the unmodified baseline.

### Changed

- Sequential fact loading tracks a completed prefix instead of rescanning the
  remaining keys after every chunk. Cancellation preserves completed facts and
  wakes waiters for the unfinished suffix.

- Actix authorizes stored posts, returns 404 for unknown IDs and generic denial
  responses, and labels its write routes as authorization-only demos. HTTP
  resource-state overrides are removed. MFA freshness rejects future assertions.
- PostgreSQL example setup uses a connection-local temporary table and requires
  `DATABASE_URL`. Fact-loading documentation now compiles as doctests.
- Lookup pages exceeding their requested limit return `LookupPageTooLarge`
  before hydration or authorization. Accidental fact reads through
  `EvaluationSession::shared_empty()` no longer retain fact state or cache entries.
- **Breaking:** repeated `subjects`, `actions`, `resources`, `context`, and
  `when` calls accumulate with AND semantics instead of replacing the earlier
  predicate. Every predicate on every axis must match. Adding a predicate can
  therefore only narrow a grant, and narrows when a veto fires. Broaden a
  grant with `PolicyExt::or` over two built policies. No replace or clear
  operation is provided; a restriction is removed by deleting its call, not by
  a later one.
- **Breaking:** `build` and `build_veto` require at least one predicate. An
  empty builder is a compile-time error. Use `allow_all` / `forbid_all` for a
  policy that applies to every request.

- Scalar builder evaluation now runs subject, action, context, resource, then
  `when` predicates, preserving insertion order and short-circuiting within each
  axis. Shared predicates run at most once per nonempty batch; empty batches
  invoke no predicates.
- The Axum demo reads authoritative invoice snapshots from an in-process store
  and applies edits only if the authorized version still matches. Unknown IDs
  return 404 and concurrent changes return 409. The demo uses loopback and an
  explicitly unauthenticated `DemoUser` extractor; invoice editing rejects
  future creation times and ages of 30 days or more.

### Rationale

- [#67](https://github.com/thepartly/gatehouse/issues/67) reports that a
  repeated setter silently discarded the earlier predicate:
  `new("ActiveAdmin").subjects(|u| u.active).subjects(|u| u.is_admin)` checked
  only `is_admin`, so an inactive admin passed. Adding a security check could
  remove one. A forgotten predicate should not become unrestricted authority
  either, so unconditional policies are named rather than inferred from an
  empty builder.

## [0.6.0-alpha.1] - 2026-09-08

### Added

- Separate `GrantResult` and `VetoResult` capabilities, `VetoPolicy`,
  `PermissionChecker::add_veto`, and `PolicyBuilder::build_veto`. Grant policies
  cannot return veto authority; veto policies cannot grant.
- `AllOfVeto`, `AnyOfVeto`, and `VetoPolicyExt` for typed veto composition;
  `GrantResult::all` / `any` for controlled custom grant aggregates.
- `PermissionChecker::add_delegate` registers both delegated capabilities
  atomically, preserving the distinction between child grant and veto failures.
- First-class `AccessEvaluation::Indeterminate` and four-valued audit
  `Decision`. Definite vetoes win; unresolved vetoes block grants; independent
  grants can supersede grant-policy failures.
- `AccessEvaluation::into_result` and typed `AccessError` retain denial versus
  indeterminate classification, reasons, complete traces, and fact errors.
- `try_filter`, `try_filter_by`, and `try_lookup_page` exclude denials and fail
  on indeterminate evaluations. Errors retain original items and decisions;
  strict lookup distinguishes evaluation, source, hydration, and contract errors.
- Recording contexts: `EvalCtx::fact` / `facts`, `BatchEvalCtx::facts_by` /
  `fact`, and `record` automatically attach consulted facts. `finish` supports
  callers evaluating policies directly.
- `FactLoadErrorKind`, `FactLoadError::kind`, and
  `FactProvenance::from_load_result` expose structured failure classifications.
- Default-enabled `tracing` feature. Disabling default features removes
  instrumentation and its dependency while retaining decisions and audit data.
  The `serde` feature remains independent.
- CI checks for formatting, MSRV, doctests, and feature combinations; recursive
  composition properties and compile-fail capability checks.

### Changed

- **Breaking:** `Policy::evaluate` / `evaluate_batch` return `GrantResult` /
  `Vec<GrantResult>`. `Effect`, `Policy::effect`, `add_forbid_policy`, and
  `PolicyBuilder::forbid` are removed. Register typed vetoes with `add_veto`.
- **Breaking:** grant combinators accept only grant policies. Veto composition
  uses its own combinators. `DelegatingPolicy` no longer implements `Policy`
  and cannot be nested in grant combinators; register it with `add_delegate`.
- **Breaking:** `PolicyEvalResult` is an audit representation, not an
  authority-bearing return type. `Combined` has `decision` instead of `outcome`
  and a `provenance` field. Typed aggregate constructors determine decisions;
  arbitrary raw trees cannot be converted into typed policy results.
- **Breaking:** fact-load failures and malformed policy batches produce
  indeterminate outcomes instead of ordinary denials. `RebacPolicy` still
  abstains on `Found(false)` and `Missing`.
- **Breaking:** `EvalCtx` / `BatchEvalCtx` require constructors; their recorder
  and session fields are private. Raw access remains through `session()`.
- **Breaking:** `FactKey` requires `Debug` and supplies `render()` for audit
  keys. `RelationshipQuery` requires `Debug` on IDs/relations and `Display` on
  relations. Its `render()` preserves the 0.5 diagnostic key format
  (`subject -[relation]-> resource`). `FactProvenance` gains `error_kind`.
- Recorded failures upgrade abstention and veto pass to indeterminate. Decisive
  grants/vetoes retain their decisions. Aggregate provenance follows the same
  rules as leaves, without synthetic children or lost successful/missing facts.
  Explicit `*_with_facts` constructors apply the same rule to their own error
  provenance, preserving the supplied reason and facts.
- `NotPolicy` preserves uncertainty, including explicit failed-load evidence
  on an abstaining result. It uses the child decision: errors retained in
  descendants do not make an otherwise settled aggregate uncertain again.
  It cannot invert a veto policy.
- ReBAC reasons classify errors without interpolating backend text; detailed
  diagnostics remain in fact provenance. HTTP examples distinguish 403 from
  outages and use strict list APIs with failure-injection coverage.
- Existing `filter`, `filter_by`, `lookup_page`, and `to_result` retain their
  deliberately lossy behavior. Prefer their strict or typed alternatives when
  outages must be surfaced.
- Indeterminate evaluations have separate telemetry outcomes and counters.
  Contract warnings are emitted only when the tracing feature is enabled.
- Refresh the locked dependency graph to current compatible releases. Direct
  dependencies are unchanged.

### Deprecated

- `AccessEvaluation::denied_due_to_fact_load_error`: classify the final outcome
  using `is_indeterminate()` / `into_result()` and inspect `fact_load_errors()`
  for diagnostics. Removal is planned for 0.7.

### Fixed

- Lookup example now enumerates all documents for admins, satisfying the
  candidate-superset contract across both admin and viewer grant paths.
- Correct benchmark fixtures so trailing grants and all-abstaining stacks
  evaluate every intended policy; previous measurements are not comparable.

### Rationale

- [#58](https://github.com/thepartly/gatehouse/issues/58) describes the lost
  error classification and silently omitted provenance that motivated
  [#59](https://github.com/thepartly/gatehouse/pull/59) and the recording contexts
  in [#64](https://github.com/thepartly/gatehouse/pull/64). In particular, case 3
  could turn a failed fact load into an ordinary denial without diagnostic evidence.
- [#61](https://github.com/thepartly/gatehouse/issues/61) and
  [#62](https://github.com/thepartly/gatehouse/issues/62) explain structural
  uncertainty and automatic fact recording;
  [#63](https://github.com/thepartly/gatehouse/issues/63) motivates enforcing
  grant/veto authority through types in the same breaking release.

## [0.5.1] - 2026-09-01

### Added

- `AccessEvaluation::fact_load_errors()` / `denied_due_to_fact_load_error()` —
  walk the evaluation trace for `FactOutcome::Error` provenance so callers can
  map infrastructure failure (e.g. HTTP 503) without hand-destructuring
  combinators. Authorization itself remains fail-closed; these helpers only
  expose *why*.
- `PolicyBuilder::new` now takes `impl Into<Cow<'static, str>>` instead of
  `impl Into<String>`, so `'static` literals (`new("AdminOnly")`) are stored as
  `Cow::Borrowed` and are zero-allocation end-to-end on the trace / `ctx.grant`
  path. Runtime names (`new(format!(...))`, `new(owned_string)`) still store
  `Cow::Owned`. Non-`'static` `&str` inputs (config/env) use the new
  `PolicyBuilder::new_owned` so the allocation is explicit.
  `PolicyBuilder::new_static` remains a thin alias for call sites that want the
  static intent in the method name.

### Security

- Remove the vulnerable `h2 0.3` path (`RUSTSEC-2026-0258`) from the Actix
  example dependency by disabling all unused Actix Web default features and
  retaining only the `macros` feature.
- Refresh the locked dependency graph to current compatible releases.

## [0.5.0] - 2026-06-27

This is a semver-major API cleanup. Gatehouse now centers public authorization
APIs around a `PolicyDomain` marker and a session-bound evaluator, removes the
no-session checker shortcut, and uses explicit policy-level
`NotApplicable`/`Forbidden` results. See `MIGRATION.md` for the upgrade path.

### Changed

- **`Policy` now takes a single `PolicyDomain` type parameter.** Define a
  domain marker with associated `Subject`, `Action`, `Resource`, and `Context`
  types, then implement `Policy<Domain>` and use `EvalCtx<'_, Domain>`.
- **Checker calls now go through `PermissionChecker::bind`.** Bind an
  `EvaluationSession`, subject, action, and context once, then call
  `BoundEvaluator::check`, `evaluate`, `evaluate_by`, `filter`, `filter_by`,
  or `lookup_page`.
  `PermissionChecker::check`, `evaluate_in_session`,
  `evaluate_batch_in_session_*`, `filter_authorized_in_session_*`, and
  `lookup_authorized*` are removed.
- **Policy-level denials are now `NotApplicable`.** `AccessEvaluation::Denied`
  remains the final top-level access denial. In policy bodies, migrate
  `ctx.deny(...)` to `ctx.not_applicable(...)`.
- **`PermissionChecker` decision semantics are fixed deny-overrides:** any
  evaluated result containing `Forbidden` denies the request, overriding grants;
  otherwise the first grant wins; otherwise the request is denied.
  Veto-capable policies are evaluated before allow-only policies.
- `PolicyBuilder` is now domain-parameterized (`PolicyBuilder::<Domain>`) and
  uses `.forbid()` for matching veto policies. A non-match remains
  `NotApplicable` and never blocks a sibling grant.
- `LookupSource` is now domain-parameterized (`LookupSource<Domain>`), and
  lookup authorization is driven through `BoundEvaluator::lookup_page`.
- `BatchEvalCtx` now carries one shared subject, action, and context for many
  resources. `PolicyBatchItem` is resource-only.
- Fact-source setup now goes through `FactRegistry` /
  `FactRegistryBuilder`; create a fresh `registry.session()` per request.
- `Effect::Deny` is renamed to `Effect::Forbid`.
- `Forbidden` now propagates through `AndPolicy`, `OrPolicy`, `NotPolicy`, and
  `DelegatingPolicy`. `NotPolicy` does not invert an active forbid into a grant.
- Public enums are now `#[non_exhaustive]`; downstream exhaustive matches need
  wildcard arms.
- `uuid` is no longer a normal dependency. It remains a dev-dependency for
  examples, tests, and doctests.
- README, crate docs, examples, tests, and benchmark docs were refreshed for
  the domain-bound evaluator API.

### Added

- `PolicyDomain`.
- `BoundEvaluator`.
- `BoundEvaluator::evaluate_by` and `BoundEvaluator::filter_by` for wide
  caller-owned rows that project to an authorization resource.
- `PolicyExt` fluent combinators: `.and(...)`, `.or(...)`, `.not()`, and
  `.boxed()`.
- `PolicyEvalResult::NotApplicable`, `not_applicable`,
  `not_applicable_with_facts`, and `EvalCtx::not_applicable`.
- `PolicyEvalResult::Forbidden`, `forbidden`, `forbidden_with_facts`,
  `is_forbidden`, `EvalCtx::forbid`, and `EvalCtx::forbid_with_facts`.
- `Policy::effect()` with `Effect::Allow`, `Effect::Forbid`, and
  `Effect::AllowOrForbid`.
- `AccessEvaluation::forbidden_by()` and `assert_forbidden_by`.
- Batch telemetry fields `policy.effect` and `policy.forbidden_count`.
- Contract-violation `WARN` when an `Effect::Allow` policy returns a
  `Forbidden` result. The veto is still honored (fail-safe), but its ordering
  is not guaranteed; the warning points to declaring `Effect::Forbid` /
  `Effect::AllowOrForbid`. Mirrors the existing warning for a `Forbid`-effect
  policy that grants.
- Optional `serde` feature for serializing decision and trace types used in
  audit logging.
- `#![forbid(unsafe_code)]`.
- Differential checker contract properties with a simple deny-overrides oracle,
  plus a focused cargo-mutants CI gate for checker/combinator semantics.

### Removed

- `AbacPolicy`; use `PolicyBuilder::when` for synchronous attribute-style
  predicates, or a hand-written `Policy<Domain>` for async/custom behavior.
- The old four-generic public policy/checker/builder surface.
- The no-session `PermissionChecker::check` shortcut and the `_in_session`
  checker method family.

## [0.4.0] - 2026-06-10

A small, backward-leaning follow-up to 0.3.0: result-type and `RbacPolicy` ergonomics, plus a reviewed-and-tightened example suite. The one thing to know when upgrading is the `RbacPolicy` role-type generalization below — existing `Uuid`-based code compiles unchanged, but a resolver closure that returned a bare `vec![]` with the role type otherwise unmentioned may now need a type annotation. The minor version bump reflects that single inference edge; everything else is additive.

### Added

- `RbacPolicy` is now generic over the role identifier type. Any `PartialEq` type works — a domain enum, string ids, or `Uuid`s — inferred from the resolver closures' return types. Existing `Uuid`-based code keeps working unchanged; the one edge is closures whose role type was previously pinned only by the impl (e.g. a bare `vec![]` with no other mention of the role type), which may now need an annotation.
- `AccessEvaluation::trace()` — returns the `EvalTrace` regardless of outcome. Both variants carry a trace; callers previously had to hand-roll the same two-arm `match` to render it.
- `PolicyEvalResult::reason_str()` — borrowing analogue of `reason()`, for callers that only need to inspect or render the reason without cloning.
- `EmptyPoliciesError` now implements `Display` and `std::error::Error`, matching every other public error type in the crate, so `AndPolicy::try_new` / `OrPolicy::try_new` failures can be printed with `{}` and propagated with `?` into boxed errors.
- `CombineOp` now derives `Copy` and `Eq`.

### Changed

- Renamed the `pg18_bulk_rebac` example to `postgres_bulk_rebac`: the SQL is ordinary PostgreSQL (`unnest … WITH ORDINALITY`, `bool_or`, an unlogged table), developed and benchmarked against PostgreSQL 18 but not requiring it. Update any `cargo run --example pg18_bulk_rebac` invocation accordingly.
- Reviewed and tightened the whole example suite (no library behavior changed). Across the board: every example now asserts its outcomes and prints its decision trace, the genuinely-empty `Context` generic is standardized on `()`, and traces render through the new `AccessEvaluation::trace()` accessor. New examples: `deny_override` (enforce "deny overrides allow" — account suspensions, legal holds — by gating the allow set behind `NotPolicy(blocklist)` under `AndPolicy`, contrasted with the tempting `OR`-checker mistake that never vetoes) and `delegating_policy` (`DelegatingPolicy` cross-domain delegation, with the trace crossing the domain boundary). Notable reworks: `rbac_policy` around a domain `Role` enum (exercising the now-generic role type); `policy_builder` so the administered organization is the *resource* rather than riding in `Context`; `rebac_policy` trimmed to the enum-relation shape with the fail-closed store-error path asserted; `actix_web` into a fact-backed integration with a collaborator (`editor`) relationship and a batched list endpoint; and `axum` down to a single resource type.

### Removed

- `examples/groups_policy.rs`, whose policy-composition and trace-reading concepts are already covered by `combinator_policy` and `policy_builder`.

## [0.3.0] - 2026-06-02

First stable release of the v0.3 line. v0.3 consolidates around request-scoped fact loading: relationship data is loaded through an `EvaluationSession` registered with a `FactSource` instead of policy-owned `RelationshipResolver`s, list endpoints batch and deduplicate without leaking policy logic into the data layer, and the trait surface tightens around `Cow<'static, str>` policy names with `ctx.grant` / `ctx.deny` shortcuts.

Beyond the request-scoped fact-loading model, three v0.3 capabilities are worth surfacing for adopters evaluating the release:

- **Per-decision audit provenance.** Every `PolicyEvalResult` leaf carries a `Vec<FactProvenance>` recording the facts the policy consulted, the load outcome, and any backend error detail — rendered inline by `EvalTrace::format` and separate from the operational `gatehouse.fact_load` tracing span used for latencies and cache-hit telemetry.
- **Multi-checker audit disambiguation.** `PermissionChecker::named(...)` records a `checker.name` field on the `evaluate_in_session` / `evaluate_batch_in_session_*` tracing spans, so audit pipelines running several checkers with overlapping policy names (an `Invoice` checker and a `Product` checker both reusing a shared `AdminOverride` policy, for example) can route by source.
- **Loom-verified session state machine.** The per-stripe fact-load coordinator is a Sans-I/O synchronous core with a loom permutation-test harness covering leader-election uniqueness, exactly-once waiter wake-up, fail-closed cancellation, multi-stripe independence, and replacement-while-in-flight. Runs as a separate CI job under `RUSTFLAGS="--cfg loom"`.

If you are upgrading from 0.2, the diff is substantial — start with `MIGRATION.md`, then read the `[0.3.0-alpha.1]`, `[0.3.0-alpha.2]`, and `[0.3.0-alpha.3]` sections below for the full breakdown of breaking changes that landed during the alpha cycle.

The diff since `[0.3.0-alpha.3]` is small:

### Added

- `examples/factsource_n_plus_one.rs` — contrastive teaching artifact pairing a "wrong" supplier policy that holds `Arc<HierarchyService>` and fires N redundant backend calls per batch against a "right" version that registers a `FactSource` and consumes via `ctx.session.get(...)`. The example reports actual backend call counts (25 vs 1 for a 25-invoice batch) so the N+1 lesson is visible at `cargo run --example`.
- `benches/README.md` cataloguing what each Criterion bench protects, with explicit callouts for the `naive_per_item_sessions` vs `checker_batch_one_session` pair (the N+1 → batched regression test) and the `policy_builder_subject_only_batch` group (per-axis shortcut throughput numbers).

### Changed

- `PolicyBuilder::when` rustdoc now telegraphs that it's the cross-axis escape hatch, not the default predicate setter. Calls out the batch-shortcut implication (axis-specific predicates participate in the subject/action once-per-batch shortcut; `.when()` always runs per-item) and offers a rule-of-thumb: if the closure ignores two or more of `(subject, action, resource, context)`, the corresponding axis-specific helper is the better fit. No API change.
- `PolicyBuilder` rustdoc now explicitly names the dynamic-name allocation footnote: builder-built policies are dynamic-name policies under the trace-path accounting; the "zero-allocation end-to-end" framing applies to hand-written `impl Policy` with a `'static` literal name. `MIGRATION.md` gains the same note.
- `PermissionChecker`'s "One checker per resource type" recipe gains a one-paragraph pointer acknowledging that downstream projects with many resource types typically wrap their per-resource checkers in a thin dispatching service trait or macro, and that gatehouse intentionally stays out of that organizational layer (downstream patterns vary widely; prescribing one shape would lock in a specific dispatching style).
- `FactSource::load_many` rustdoc now names the silent-misattribution failure mode: a result vector with the right length but the wrong order has no detection path, since the session can't re-key against the inputs. Documents the standard fixes (`WITH ORDINALITY` for SQL, re-index for map-returning DataLoaders).
- README's Tracing and Telemetry section warns that `policy.result.reason` and `FactProvenance.detail` are emitted verbatim to every subscriber; treat reason strings as part of the public audit surface and keep credentials, tokens, and unredacted PII out of them.
- README's Batch Authorization section now names the `PolicyBuilder`-specific scope of the per-axis `.subjects()`/`.actions()` short-circuit win: hand-written `Policy::evaluate_batch` impls that don't override get nothing for free.
- `examples/mfa_freshness_context.rs`'s `HighValueRequiresFreshMfa` carries a "DO NOT add this policy directly to a `PermissionChecker`" warning at the struct level and at the grant site. The "rule doesn't apply → grant" pattern is correct under `AndPolicy` (the example's intended composition) but would grant every below-threshold call under the checker's default OR semantics — a real footgun for an example file readers copy from.

### Fixed

- `impl<S, R, A, C> Policy<S, R, A, C> for Box<dyn Policy<S, R, A, C>>` had `Send + Sync` bounds on each type parameter, over-constraining relative to the trait declaration (`Sync` only). Adopters with `!Send` subject/resource/action/context types can now box their policies. No code change for the common case; the previous bounds were strictly stricter than the trait required.

## [0.3.0-alpha.3] - 2026-06-01

API ergonomics + performance consolidation. The headline changes:

- `PermissionChecker::check`, `PermissionChecker::named`, `EvalCtx::grant` / `deny` shortcuts, and trace-aware test helpers — adopters write less boilerplate in policy bodies and unit tests.
- `Policy::policy_type` returns `Cow<'static, str>`; **static-name** policies (those that return `Cow::Borrowed("MyPolicy")` from a literal) are zero-allocation end-to-end on the helper path. Dynamic-name policies — including everything built via `PolicyBuilder::new(name)`, since the builder stores its name as an owned `String` — pay one allocation per call (down from a `String` round trip in earlier alphas).
- `PolicyBuilder`-built policies short-circuit batch-shared axes (`.subjects()`, `.actions()`) once per batch — bench-measured 13–32% throughput improvement, growing with batch size.
- The two `*_with_context_in_session_by` batch methods are renamed `*_in_session_by_resource`. Old names are removed (no deprecation alias).

### Breaking

- `PolicyEvalResult::Granted` / `Denied` / `Combined` (and `AccessEvaluation::Granted`) now store `policy_type` as `Cow<'static, str>` instead of `String`. The `granted` / `denied` / `granted_with_facts` / `denied_with_facts` constructors accept `impl Into<Cow<'static, str>>`. Combined with the trait change below, static-name policies are zero-allocation end-to-end (direct constructor calls and the new `EvalCtx::grant` / `deny` shortcuts both go through `Cow::Borrowed`). Dynamic-name policies still pay per call — see the next bullet and the `EvalCtx::policy_type` rustdoc for the full accounting.
- `Policy::policy_type` return type changed from `&str` to `Cow<'static, str>`. Built-in policies return `Cow::Borrowed("Name")` and pay zero allocations. Migrate downstream policies with one line per impl: `fn policy_type(&self) -> Cow<'static, str> { Cow::Borrowed("MyPolicy") }`. Dynamic-name policies return `Cow::Owned(self.name.clone())` and pay one allocation per `policy_type()` call (where the previous `&str` API let them return `&self.name` without allocating), plus one more on the single-item `ctx.grant` / `ctx.deny` helper path. The batch path additionally clones the name into each `BatchEvalCtx` chunk. See the `EvalCtx::policy_type` rustdoc for the full accounting and prefer a `'static` name when you can.
- `EvalCtx` and `BatchEvalCtx` gain a `policy_type: Cow<'static, str>` field, captured once per evaluation by the checker (and by combinators when they fan out). Custom `Policy` impls and tests that build these directly need to populate it.
- `PermissionChecker::evaluate_batch_with_context_in_session_by` renamed to `evaluate_batch_in_session_by_resource`; `filter_authorized_with_context_in_session_by` renamed to `filter_authorized_in_session_by_resource`. The new `_by_resource` suffix mirrors the existing `_by` (per-item `(R, C)`) and makes the distinguishing axis explicit. Old names are removed; migrate with:

  ```
  s/evaluate_batch_with_context_in_session_by/evaluate_batch_in_session_by_resource/g
  s/filter_authorized_with_context_in_session_by/filter_authorized_in_session_by_resource/g
  ```
- `DelegatingPolicy` constructor `policy_type` parameter changed from `impl Into<String>` to `impl Into<Cow<'static, str>>` to match the trait return type.

### Added

- `PermissionChecker::check(subject, action, resource, context)` — convenience wrapper for RBAC/ABAC-only callers that internally uses `EvaluationSession::shared_empty()`. For checkers with any fact-backed policy, call `evaluate_in_session` directly so the session can carry registered `FactSource`s.
- `PermissionChecker::named(name)` constructor and `name()` accessor. The name is recorded on the `evaluate_in_session` and `evaluate_batch_in_session_*` tracing spans as `checker.name` so multi-checker audit pipelines can disambiguate which checker produced each evaluation when policy names are shared. `Cow<'static, str>`, so static literals are zero-allocation.
- `EvalCtx::grant` / `deny` / `grant_with_facts` / `deny_with_facts` shortcut methods that build a `PolicyEvalResult` tagged with `ctx.policy_type`, so policy bodies no longer have to re-pass `self.policy_type()`. Both `grant` and `deny` take the reason as `impl Into<String>` for symmetry; the rare no-reason grant case can still use `PolicyEvalResult::granted(name, None)` directly.
- `AccessEvaluation` test helpers: `assert_granted_by`, `assert_denied`, `assert_denied_with_reason_containing`, plus non-panicking `granted_policy_type()` and `denied_reason()` accessors. Cuts the boilerplate of pattern-matching the evaluation in policy unit tests.
- Trace-aware test helpers `AccessEvaluation::assert_denied_by(policy_type)` (symmetric with `assert_granted_by`) and `assert_trace_contains(needle)`. `assert_denied_with_reason_containing` matches only the top-level summary reason — which is hardcoded to `"All policies denied access"` when no policy granted, so per-policy denial reasons live only in the trace tree. The new helpers walk the trace and substring-match `display_trace()` respectively for the multi-policy case.

### Changed

- Built-in `AbacPolicy` and `RbacPolicy` migrated to the new `ctx.grant` / `ctx.deny` shortcuts. Combinators populate the inner `EvalCtx` / `BatchEvalCtx` with the inner policy's name when dispatching, including the `NotPolicy::evaluate_batch` path that previously forwarded the outer ctx unchanged (and would have tagged any wrapped policy's batch leaves as `NotPolicy`).
- README, lib.rs Quick Start/Custom Policies doctests, and the RBAC/ABAC-only examples (`rbac_policy`, `policy_builder`, `groups_policy`, `actix_web`) migrated to `checker.check(...)` for the everyday RBAC/ABAC path.
- Custom-policy examples (`groups_policy`, `combinator_policy`, `lookup_in_ram`) migrated to the `ctx.grant` / `ctx.deny` shortcuts.
- `axum` example's `TestCheckerExt` test helper deleted now that `PermissionChecker::check` is the supported entry point.
- Combinator implementations drop the redundant `Cow::Owned(self.policy_type().to_string())` wrapping now that `policy_type()` already returns `Cow<'static, str>`.
- `PermissionChecker` docs gain a "One checker per resource type" recipe naming the idiomatic shape and the tag-enum anti-pattern, plus a sibling "Modeling list/scope endpoints" recipe showing how to compose a scope checker (`OrgScope` × `ListAction`) with a per-item checker driven by `lookup_authorized_*` without resorting to `enum Resource { Item, Listing }` discriminators.
- `PolicyBuilder` docs gain a "Type-inference notes" section listing the three patterns that anchor `<S, R, A, C>` (typed predicate closures, bind-site annotation, turbofish) and calling out the misleading "type annotations needed for `&_`" closure error that actually points at `::new`.
- Crate-level, `FactSource`, and `Hydrator` rustdoc now frame these traits as gatehouse's request-scoped DataLoader-style primitives, and call out that callers may invoke an existing DataLoader implementation (`async_graphql::dataloader` from the `async-graphql` crate, the `ultra-batch` crate, or a home-grown batcher) directly from inside `FactSource::load_many` or `Hydrator::hydrate`. Gatehouse owns the per-request fact graph; the underlying loader owns batching across the rest of the request and any longer-lived caching. The `Hydrator` docs also call out that gatehouse expects `Vec<Option<Resource>>` in input order, so a hydrator wrapping a map-returning DataLoader re-orders the loader's output back into the slice shape.
- Examples polished for v0.3 idiom: `combinator_policy` uses `EvaluationSession::empty()` for its RBAC/ABAC-only setup; `groups_policy` gained a `//!` file header. (The `axum` test helper formerly named `evaluate_access` was subsequently removed entirely — see the migration bullet above — once `PermissionChecker::check` landed.)
- `PolicyBuilder`-built policies override `Policy::evaluate_batch` to short-circuit the batch-shared axes. The `.subjects()` and `.actions()` predicates are evaluated at most once per batch instead of once per item; per-item axes (`.resources()`, `.context()`, `.when()`) still run per item. Two wins:
  - **Reduced trace volume** in `PermissionChecker::evaluate_batch_in_session_by` for policies whose discriminator is subject- or action-only — the per-item `gatehouse::security` events collapse to one outcome for the batch.
  - **Measurable throughput**, growing with batch size. Criterion benches show 13% faster at N=1, 18% at N=10, 32% at N=100 vs the same shape through the serial-loop default. Static-name hand-written policies still beat both; prefer a `'static` name table when you can.
- `PermissionChecker::evaluate_in_session` (single-item path) now moves the policy's `policy_type` straight into the constructed `EvalCtx` instead of cloning, and destructures it back out on the grant branch. Static-name policies are unchanged (the clone was already free for `Cow::Borrowed`); dynamic-name policies pay one allocation per evaluation here instead of two.
- `Policy::evaluate` rustdoc now signposts the "register a `FactSource` instead of calling the backing service directly" pattern for I/O whose result depends on subject-derived data but not resource. `FactSource` rustdoc gains a `(subject, scope) → resolved-id` example showing that the trait isn't limited to relationship-shaped facts.
- `Policy::evaluate_batch` rustdoc now names the design intent: serial-by-default because the trait can't know your concurrency budget, with explicit guidance on the override shapes (`join_all`, `FuturesUnordered`, semaphore-bounded) for callers who can.

## [0.3.0-alpha.2] - 2026-06-01

### Breaking

- `PolicyEvalResult::Granted` and `PolicyEvalResult::Denied` gain a `provenance: Vec<FactProvenance>` field recording the facts a policy consulted to reach its decision. Construct results via the new `PolicyEvalResult::granted`/`denied` (or `granted_with_facts`/`denied_with_facts`) constructors instead of struct literals.
- `RebacPolicy` now requires its subject and resource ID types to implement `Debug` so the consulted relationship can be rendered into decision provenance.

### Added

- `LookupSource` and `Hydrator` traits plus `PermissionChecker::lookup_authorized` and `lookup_authorized_page` for "what can this subject see?" list endpoints. The source enumerates a candidate superset; the hydrator resolves IDs to caller-owned resources (with explicit "no longer exists" via `Option<Resource>`); the full policy stack still authorizes each hydrated candidate. Cursor-progress is enforced (no infinite loops on stuck sources). See `examples/lookup_in_ram.rs`. (#24)
- `FactProvenance` and `FactOutcome`: per-decision fact provenance attached to `PolicyEvalResult` leaf nodes and rendered inline by `EvalTrace::format`. `RebacPolicy` records the relationship it consulted, the load outcome, and any backend error detail. Operational fact-load telemetry remains on the `gatehouse.fact_load` tracing span.
- `PolicyEvalResult::granted`, `denied`, `granted_with_facts`, and `denied_with_facts` constructors and a `provenance()` accessor.

### Changed

- Internal refactor: the per-stripe session state machine is now a private synchronous core (`FactStripeCore<K, W>`) with no async, no tracing, and a generic waiter type. `FactState<K>` remains the async adapter that owns locks, the source, and tracing. No public API change. (#28)
- Expanded and clarified docs: `RelationshipQuery`, `FactLoadResult` (rationale vs `Result<Option<V>, FactLoadError>`), `BatchEvalCtx` single-action design and escape hatches, `EvaluationSession` (no TTL; layer longer-lived caching inside a `FactSource`), the `shared_empty`/`register` panic rationale, and the `LoaderCancelled` error.

### Tests

- Loom permutation-test harness for the session fact-load state machine. Seven models cover leader-election uniqueness, exactly-once waiter wake-up on finish, fail-closed cancellation, cache-write visibility, replacement atomicity w.r.t. planning, multi-stripe independence, and replacement rejection while a leader is in flight. Run under `RUSTFLAGS="--cfg loom" cargo test --lib --release` and as a separate CI job. (#29)

## [0.3.0-alpha.1] - 2026-05-27

### Breaking

- **FactSource-backed ReBAC**: `RelationshipResolver` has been removed. `RebacPolicy` now extracts subject/resource IDs, builds `RelationshipQuery` keys, and loads relationship facts through a request-scoped `EvaluationSession` registered with a `FactSource`. (#20)
- **Session-aware policy API**: `Policy::evaluate_access(...)` has been replaced by `Policy::evaluate(&EvalCtx)` and `Policy::evaluate_batch(&BatchEvalCtx)`. `PermissionChecker` evaluation now takes an explicit `EvaluationSession`; RBAC/ABAC-only callers can use `EvaluationSession::empty()`.
- **Borrowed policy type names**: `Policy::policy_type` now returns `&str` instead of allocating a `String`.
- **Sync policy inputs**: `Policy` and `PermissionChecker` now require `Subject`, `Resource`, `Action`, and `Context` to be `Sync` so batch contexts can borrow them across async evaluation.

### Added

- Batch authorization APIs for evaluating or filtering caller-owned resource/context pairs while preserving input order and duplicate resources. (#17)
- `FactKey`, `FactLoadResult`, `FactLoadError`, `FactSource`, and `RelationshipQuery` as the new fact-loading layer for ReBAC and future fact-backed policies.
- Request-scoped fact caching, duplicate-key expansion, source-level chunking via `FactSource::max_batch_size`, and in-flight load coalescing.
- `EvaluationSession::builder()` for declaring all request-scoped fact sources in one place.
- `EvaluationSession::shared_empty()` for hot RBAC/ABAC-only paths that should not allocate a fresh empty session per call.
- `EvaluationSession::try_register`, `try_register_arc`, `try_replace`, and `try_replace_arc` for non-panicking fact-source setup.
- `DelegatingPolicy` for cross-domain authorization delegation through a child `PermissionChecker` while preserving child batch evaluation and trace output.
- `PermissionChecker::evaluate_batch_resources_in_session` and `filter_authorized_resources_in_session` for resource-only batches with unit context.
- `PermissionChecker::with_max_batch_size` as a defensive cap for policy batch calls.
- PostgreSQL 18 bulk ReBAC example demonstrating an in-memory public-post policy composed with SQL-backed relationship facts, ordered `unnest ... WITH ORDINALITY` loading, and point-vs-bulk behavior.
- Axum example bulk invoice listing endpoint demonstrating app-state fact sources and request-scoped `EvaluationSession` registration.
- In-RAM ReBAC example and Criterion benchmarks for shared in-process `FactSource` usage, session overhead, latency-injected batching, and in-flight coalescing.

### Changed

- `AndPolicy`, `OrPolicy`, `NotPolicy`, boxed `dyn Policy`, and `RebacPolicy` now preserve batching through their batch evaluation paths.
- `EvaluationSession::register` and `register_arc` now fail fast on duplicate fact-source registration; use `replace` or `replace_arc` when overwriting is intentional, or the `try_*` variants when setup should return errors instead.
- Evaluation tracing now records single-item outcome fields, batch item/grant/deny counts, and per-policy chunk pending/grant/deny counts for batch evaluation.
- README and rustdocs now frame Gatehouse as an in-process authorization engine with request-scoped fact loading, and document decision semantics, short-circuit trace behavior, batch authorization, fact-backed ReBAC, and telemetry fields.
- README and rustdocs now document batch tracing fields and the typed-relation-to-backend-storage boundary for SQL-backed ReBAC sources.

### Fixed

- Fact sources that return the wrong number of results now fail closed with `FactLoadError::SourceContractViolation` instead of panicking or producing partial results.
- Cancelled or panicking leader tasks for in-flight fact loads now wake waiters with `FactLoadError::LoaderCancelled` instead of leaving them pending forever.
- Source replacement now checks in-flight loads, installs the new source, and clears cached facts while holding the same session registry lock, so readers cannot observe old cached facts after a replacement is installed.
- SQL-backed example fact sources now map backend errors to fail-closed `FactLoadResult::Error` values instead of panicking.

## [0.2.0] - 2026-02-17

### Breaking

- **Generic relationship types for ReBAC**: `RelationshipResolver<S, R>` is now `RelationshipResolver<S, R, Re>` and `RebacPolicy` gains a `Re` type parameter. This allows using enums or other domain-specific types instead of `&str` for compile-time safety. `Re` must implement `Display` for human-readable policy evaluation messages. (#10, #14)

### Added

- `#![warn(missing_docs)]` lint enforced — all public items now have documentation. (#13)
- Quick Start section in module-level docs showing `PolicyBuilder` usage.
- Standalone doc examples for `PolicyBuilder`, `RbacPolicy`, `EvalTrace`, and `AccessEvaluation::to_result`.
- Enum-based relationship example in `examples/rebac_policy.rs`.

### Changed

- Updated dependencies. (#12)

## [0.1.4] - 2025-10-21

- Add benchmarks.
- Refined the security rule telemetry to reuse cached policy metadata and emit structured `tracing::trace!` events.
