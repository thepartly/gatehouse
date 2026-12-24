#![cfg(feature = "tracing")]

use async_trait::async_trait;
use gatehouse::{
    BatchEvalCtx, EvalCtx, EvaluationSession, FactOutcome, FactProvenance, GrantResult,
    PermissionChecker, Policy, PolicyBuilder, PolicyDomain, PolicyExt, SecurityRuleMetadata,
    VetoPolicy, VetoResult,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Record};
use tracing::{Id, Subscriber};
use tracing_subscriber::layer::{Context as LayerContext, SubscriberExt};
use tracing_subscriber::registry::{LookupSpan, Registry};
use tracing_subscriber::Layer;

#[derive(Clone)]
struct Subject;

#[derive(Clone)]
struct Action;

#[derive(Clone)]
struct Ctx;

#[derive(Clone)]
struct Resource {
    allowed: bool,
}

struct Domain;

impl PolicyDomain for Domain {
    type Subject = Subject;
    type Action = Action;
    type Resource = Resource;
    type Context = Ctx;
}

struct TracePolicy;

#[async_trait]
impl Policy<Domain> for TracePolicy {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Domain>) -> GrantResult {
        result_for(ctx.resource.allowed)
    }

    async fn evaluate_batch<'item>(&self, ctx: &BatchEvalCtx<'item, Domain>) -> Vec<GrantResult> {
        ctx.items
            .iter()
            .map(|item| result_for(item.resource.allowed))
            .collect()
    }

    fn policy_type(&self) -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("TracePolicy")
    }
}

struct IndeterminateTracePolicy;

#[async_trait]
impl Policy<Domain> for IndeterminateTracePolicy {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Domain>) -> GrantResult {
        ctx.indeterminate("fact backend unreachable")
    }

    fn policy_type(&self) -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("IndeterminateTracePolicy")
    }
}

struct WrongLengthTracePolicy;

#[async_trait]
impl VetoPolicy<Domain> for WrongLengthTracePolicy {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Domain>) -> VetoResult {
        ctx.pass("not applicable")
    }

    async fn evaluate_batch<'item>(&self, _ctx: &BatchEvalCtx<'item, Domain>) -> Vec<VetoResult> {
        Vec::new()
    }

    fn policy_type(&self) -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("WrongLengthTracePolicy")
    }
}

struct RecordedErrorCombinedPolicy;

#[async_trait]
impl Policy<Domain> for RecordedErrorCombinedPolicy {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Domain>) -> GrantResult {
        ctx.record(FactProvenance::new(
            "membership",
            "Membership(7)",
            FactOutcome::Error,
            Some("membership backend unavailable".to_string()),
        ));
        GrantResult::all(self.policy_type(), Vec::new())
    }

    fn policy_type(&self) -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("RecordedErrorCombinedPolicy")
    }
}

fn result_for(allowed: bool) -> GrantResult {
    if allowed {
        GrantResult::granted("TracePolicy", Some("allowed".to_string()))
    } else {
        GrantResult::not_applicable("TracePolicy", "denied")
    }
}

#[derive(Clone, Debug)]
struct CapturedSpan {
    name: String,
    fields: BTreeSet<String>,
    values: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
struct CapturedEvent {
    target: String,
    level: String,
    values: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
struct CapturedTelemetry {
    spans: Arc<Mutex<Vec<Arc<Mutex<CapturedSpan>>>>>,
    events: Arc<Mutex<Vec<CapturedEvent>>>,
}

impl CapturedTelemetry {
    fn span_snapshot(&self) -> Vec<CapturedSpan> {
        self.spans
            .lock()
            .unwrap()
            .iter()
            .map(|span| span.lock().unwrap().clone())
            .collect()
    }

    fn event_snapshot(&self) -> Vec<CapturedEvent> {
        self.events.lock().unwrap().clone()
    }
}

struct CaptureLayer {
    captured: CapturedTelemetry,
}

impl<S> Layer<S> for CaptureLayer
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: LayerContext<'_, S>) {
        let mut visitor = FieldValues::default();
        attrs.record(&mut visitor);
        let span = Arc::new(Mutex::new(CapturedSpan {
            name: attrs.metadata().name().to_string(),
            fields: attrs
                .metadata()
                .fields()
                .iter()
                .map(|field| field.name().to_string())
                .collect(),
            values: visitor.values,
        }));

        if let Some(ctx_span) = ctx.span(id) {
            ctx_span.extensions_mut().insert(Arc::clone(&span));
        }
        self.captured.spans.lock().unwrap().push(span);
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: LayerContext<'_, S>) {
        let Some(ctx_span) = ctx.span(id) else {
            return;
        };
        let Some(span) = ctx_span
            .extensions()
            .get::<Arc<Mutex<CapturedSpan>>>()
            .cloned()
        else {
            return;
        };

        let mut visitor = FieldValues::default();
        values.record(&mut visitor);
        span.lock().unwrap().values.extend(visitor.values);
    }

    fn on_event(&self, event: &tracing::Event<'_>, _ctx: LayerContext<'_, S>) {
        let mut visitor = FieldValues::default();
        event.record(&mut visitor);
        self.captured.events.lock().unwrap().push(CapturedEvent {
            target: event.metadata().target().to_string(),
            level: event.metadata().level().to_string(),
            values: visitor.values,
        });
    }
}

#[derive(Default)]
struct FieldValues {
    values: BTreeMap<String, String>,
}

impl FieldValues {
    fn insert(&mut self, field: &Field, value: impl Into<String>) {
        self.values.insert(field.name().to_string(), value.into());
    }
}

impl Visit for FieldValues {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert(field, format!("{value:?}"));
    }
}

/// Permissive no-op global subscriber. Installed once on first call to
/// `capture_async` so the process-wide tracing callsite cache locks in
/// `Interest::sometimes` for every callsite. Without this, a parallel test
/// thread that hits a tracing callsite before any subscriber is installed
/// will poison the cache with `Interest::never`, and later threads using
/// `with_default(...)` see zero spans/events.
struct PermissiveNoop;
impl Subscriber for PermissiveNoop {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, _: &tracing::Event<'_>) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

fn install_permissive_global() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(PermissiveNoop);
    });
}

fn capture_async<F, Fut, T>(f: F) -> (T, Vec<CapturedSpan>)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = T>,
{
    let (output, spans, _events) = capture_async_with_events(f);
    (output, spans)
}

fn capture_async_with_events<F, Fut, T>(f: F) -> (T, Vec<CapturedSpan>, Vec<CapturedEvent>)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = T>,
{
    install_permissive_global();
    let captured = CapturedTelemetry::default();
    let subscriber = Registry::default().with(CaptureLayer {
        captured: captured.clone(),
    });
    let output = tracing::subscriber::with_default(subscriber, || tokio_test::block_on(f()));
    (output, captured.span_snapshot(), captured.event_snapshot())
}

fn span<'a>(spans: &'a [CapturedSpan], name: &str) -> &'a CapturedSpan {
    spans
        .iter()
        .find(|span| span.name == name)
        .unwrap_or_else(|| panic!("missing span {name}; captured spans: {spans:#?}"))
}

fn assert_fields(span: &CapturedSpan, expected: &[&str]) {
    for field in expected {
        assert!(
            span.fields.contains(*field),
            "span {} missing field {field}; fields: {:?}",
            span.name,
            span.fields
        );
    }
}

fn assert_value(span: &CapturedSpan, field: &str, expected: &str) {
    assert_eq!(
        span.values.get(field).map(String::as_str),
        Some(expected),
        "span {} field {field}; values: {:?}",
        span.name,
        span.values
    );
}

fn assert_event_value(event: &CapturedEvent, field: &str, expected: &str) {
    assert_eq!(
        event.values.get(field).map(String::as_str),
        Some(expected),
        "event {} field {field}; values: {:?}",
        event.target,
        event.values
    );
}

fn checker_with_policy() -> PermissionChecker<Domain> {
    let mut checker = PermissionChecker::new().with_max_batch_size(NonZeroUsize::new(2).unwrap());
    checker.add_policy(TracePolicy);
    checker
}

#[test]
fn tracing_fields_are_recorded_for_granted_decisions() {
    let checker = checker_with_policy();
    let session = EvaluationSession::empty();
    let (_result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .check(&Resource { allowed: true })
            .await
    });

    let single = span(&spans, "evaluate_one");
    assert_fields(single, &["policy_count", "outcome", "policy.type"]);
    assert_value(single, "policy_count", "1");
    assert_value(single, "outcome", "granted");
    assert_value(single, "policy.type", "TracePolicy");

    let checker = checker_with_policy();
    let session = EvaluationSession::empty();
    let (_result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .evaluate(vec![Resource { allowed: true }])
            .await
    });

    let batch = span(&spans, "evaluate_batch");
    assert_fields(
        batch,
        &[
            "item_count",
            "granted_count",
            "denied_count",
            "max_batch_size",
            "policy_count",
        ],
    );
    assert_value(batch, "policy_count", "1");
    assert_value(batch, "item_count", "1");
    assert_value(batch, "granted_count", "1");
    assert_value(batch, "denied_count", "0");
    assert_value(batch, "max_batch_size", "2");

    let policy = span(&spans, "gatehouse.batch_policy");
    assert_fields(
        policy,
        &[
            "policy.type",
            "policy.pending_count",
            "policy.chunk_index",
            "policy.chunk_count",
            "policy.granted_count",
            "policy.denied_count",
        ],
    );
    assert_value(policy, "policy.type", "TracePolicy");
    assert_value(policy, "policy.pending_count", "1");
    assert_value(policy, "policy.chunk_index", "0");
    assert_value(policy, "policy.chunk_count", "1");
    assert_value(policy, "policy.granted_count", "1");
    assert_value(policy, "policy.denied_count", "0");
}

#[test]
fn tracing_records_one_batch_policy_span_per_chunk() {
    let checker = checker_with_policy();
    let session = EvaluationSession::empty();
    let (_result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .evaluate(vec![
                Resource { allowed: true },
                Resource { allowed: false },
                Resource { allowed: true },
            ])
            .await
    });

    let policy_spans = spans
        .iter()
        .filter(|span| span.name == "gatehouse.batch_policy")
        .collect::<Vec<_>>();
    assert_eq!(policy_spans.len(), 2, "expected one span per policy chunk");

    assert_value(policy_spans[0], "policy.pending_count", "2");
    assert_value(policy_spans[0], "policy.chunk_index", "0");
    assert_value(policy_spans[0], "policy.chunk_count", "2");
    assert_value(policy_spans[0], "policy.granted_count", "1");
    assert_value(policy_spans[0], "policy.denied_count", "1");

    assert_value(policy_spans[1], "policy.pending_count", "1");
    assert_value(policy_spans[1], "policy.chunk_index", "1");
    assert_value(policy_spans[1], "policy.chunk_count", "2");
    assert_value(policy_spans[1], "policy.granted_count", "1");
    assert_value(policy_spans[1], "policy.denied_count", "0");
}

#[test]
fn tracing_fields_are_recorded_for_denied_decisions() {
    let checker = checker_with_policy();
    let session = EvaluationSession::empty();
    let (_result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .check(&Resource { allowed: false })
            .await
    });

    let single = span(&spans, "evaluate_one");
    assert_fields(single, &["policy_count", "outcome", "policy.type"]);
    assert_value(single, "policy_count", "1");
    assert_value(single, "outcome", "denied");

    let checker = checker_with_policy();
    let session = EvaluationSession::empty();
    let (_result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .evaluate(vec![Resource { allowed: false }])
            .await
    });

    let batch = span(&spans, "evaluate_batch");
    assert_fields(
        batch,
        &[
            "item_count",
            "granted_count",
            "denied_count",
            "max_batch_size",
            "policy_count",
        ],
    );
    assert_value(batch, "policy_count", "1");
    assert_value(batch, "item_count", "1");
    assert_value(batch, "granted_count", "0");
    assert_value(batch, "denied_count", "1");
    assert_value(batch, "max_batch_size", "2");
}

#[test]
fn tracing_fields_are_recorded_for_empty_policy_decisions() {
    let checker = PermissionChecker::<Domain>::new();
    let session = EvaluationSession::empty();
    let (_result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .check(&Resource { allowed: true })
            .await
    });

    let single = span(&spans, "evaluate_one");
    assert_fields(single, &["policy_count", "outcome", "policy.type"]);
    assert_value(single, "policy_count", "0");
    assert_value(single, "outcome", "denied");

    let checker =
        PermissionChecker::<Domain>::new().with_max_batch_size(NonZeroUsize::new(2).unwrap());
    let session = EvaluationSession::empty();
    let (_result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .evaluate(vec![Resource { allowed: true }])
            .await
    });

    let batch = span(&spans, "evaluate_batch");
    assert_fields(
        batch,
        &[
            "item_count",
            "granted_count",
            "denied_count",
            "max_batch_size",
            "policy_count",
        ],
    );
    assert_value(batch, "policy_count", "0");
    assert_value(batch, "item_count", "1");
    assert_value(batch, "granted_count", "0");
    assert_value(batch, "denied_count", "1");
    assert_value(batch, "max_batch_size", "2");
}

#[test]
fn named_checker_records_name_on_evaluate_span() {
    let mut checker = PermissionChecker::<Domain>::named("InvoiceItemChecker");
    checker.add_policy(TracePolicy);
    let session = EvaluationSession::empty();
    let (_result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .check(&Resource { allowed: true })
            .await
    });

    let single = span(&spans, "evaluate_one");
    assert_value(single, "checker.name", "InvoiceItemChecker");
}

#[test]
fn unnamed_checker_omits_checker_name_field() {
    let checker = checker_with_policy();
    let session = EvaluationSession::empty();
    let (_result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .check(&Resource { allowed: true })
            .await
    });

    let single = span(&spans, "evaluate_one");
    // Span declares the field but does not record a value when the checker
    // has no name.
    assert!(
        !single.values.contains_key("checker.name"),
        "checker.name should be unrecorded on an unnamed checker; values: {:?}",
        single.values
    );
}

#[test]
fn named_checker_records_name_on_batch_span() {
    let mut checker = PermissionChecker::<Domain>::named("InvoiceItemChecker");
    checker.add_policy(TracePolicy);
    let session = EvaluationSession::empty();
    let (_result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .evaluate(vec![Resource { allowed: true }])
            .await
    });

    let batch = span(&spans, "evaluate_batch");
    assert_value(batch, "checker.name", "InvoiceItemChecker");
}

#[test]
fn tracing_fields_are_recorded_for_forbidden_decisions() {
    // A grant policy that would grant, blocked by a registered veto.
    let mut checker = PermissionChecker::new();
    checker.add_policy(TracePolicy);
    checker.add_veto(PolicyBuilder::<Domain>::new("GlobalFreeze").forbid_all());

    let session = EvaluationSession::empty();
    let (result, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .check(&Resource { allowed: true })
            .await
    });
    assert!(!result.is_granted());

    // The single-evaluation span attributes the denial to the forbid.
    let single = span(&spans, "evaluate_one");
    assert_value(single, "outcome", "denied");
    assert_value(single, "policy.type", "GlobalFreeze");

    // The batch policy span carries the declared effect and the forbid count.
    let (_results, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .evaluate(vec![Resource { allowed: true }])
            .await
    });

    // Forbid-first scheduling: the first batch_policy span is the forbid policy.
    let policy = span(&spans, "gatehouse.batch_policy");
    assert_value(policy, "policy.type", "GlobalFreeze");
    assert_value(policy, "policy.effect", "deny");
    assert_value(policy, "policy.forbidden_count", "1");
    assert_value(policy, "policy.granted_count", "0");
}

#[test]
fn tracing_records_indeterminate_outcomes_and_batch_counts() {
    let mut checker = PermissionChecker::new();
    checker.add_policy(IndeterminateTracePolicy);
    let session = EvaluationSession::empty();

    // Single path: the evaluation span attributes the indeterminate
    // outcome to the failing policy.
    let (result, spans, events) = capture_async_with_events(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .check(&Resource { allowed: true })
            .await
    });
    assert!(result.is_indeterminate());
    let single = span(&spans, "evaluate_one");
    assert_value(single, "outcome", "indeterminate");
    assert_value(single, "policy.type", "IndeterminateTracePolicy");
    let security_event = events
        .iter()
        .find(|event| event.target == "gatehouse::security")
        .unwrap_or_else(|| panic!("missing security event; events: {events:#?}"));
    assert_event_value(security_event, "event.outcome", "unknown");

    // Batch path: indeterminate results are counted separately from
    // ordinary denials on the per-policy span. Two items pin the counter
    // arithmetic (a broken increment would report 0 or 1, not 2).
    let (_results, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .evaluate(vec![
                Resource { allowed: true },
                Resource { allowed: false },
            ])
            .await
    });
    let policy = span(&spans, "gatehouse.batch_policy");
    assert_value(policy, "policy.type", "IndeterminateTracePolicy");
    assert_value(policy, "policy.indeterminate_count", "2");
    assert_value(policy, "policy.denied_count", "0");
    assert_value(policy, "policy.granted_count", "0");
    assert_value(policy, "policy.forbidden_count", "0");

    let batch = span(&spans, "evaluate_batch");
    assert_value(batch, "item_count", "2");
    assert_value(batch, "granted_count", "0");
    assert_value(batch, "denied_count", "0");
    assert_value(batch, "indeterminate_count", "2");
}

#[test]
fn tracing_records_combined_indeterminate_with_recorded_errors() {
    let mut checker = PermissionChecker::new();
    checker.add_policy(RecordedErrorCombinedPolicy);
    let session = EvaluationSession::empty();

    let (result, spans, events) = capture_async_with_events(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .check(&Resource { allowed: false })
            .await
    });

    result.assert_indeterminate();
    assert_value(
        span(&spans, "evaluate_one"),
        "policy.type",
        "RecordedErrorCombinedPolicy",
    );
    assert_eq!(result.fact_load_errors().len(), 1);

    let event = events
        .iter()
        .find(|event| {
            event
                .values
                .get("policy.type")
                .is_some_and(|value| value == "RecordedErrorCombinedPolicy")
        })
        .expect("aggregate security event");
    assert_event_value(event, "event.outcome", "unknown");
    assert!(!events.iter().any(|event| event.level == "WARN"));
}

#[test]
fn tracing_records_wrong_length_batch_policy_denials() {
    let mut checker = PermissionChecker::new();
    checker.add_veto(WrongLengthTracePolicy);
    let session = EvaluationSession::empty();
    let (_results, spans) = capture_async(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .evaluate(vec![
                Resource { allowed: true },
                Resource { allowed: false },
            ])
            .await
    });

    let policy = span(&spans, "gatehouse.batch_policy");
    assert_value(policy, "policy.type", "WrongLengthTracePolicy");
    // A wrong-length batch is a broken policy contract: the items could
    // not be evaluated, so they are counted (and surfaced) as
    // indeterminate rather than denied.
    assert_value(policy, "policy.indeterminate_count", "2");
    assert_value(policy, "policy.denied_count", "0");
    assert_value(policy, "policy.granted_count", "0");
    assert_value(policy, "policy.forbidden_count", "0");
}

#[test]
fn wrong_length_veto_emits_contract_warning() {
    let mut checker = PermissionChecker::new();
    checker.add_veto(WrongLengthTracePolicy);
    checker.add_policy(TracePolicy);
    let session = EvaluationSession::empty();
    let (results, spans, events) = capture_async_with_events(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .evaluate(vec![
                Resource { allowed: true },
                Resource { allowed: false },
            ])
            .await
    });
    assert!(results.iter().all(|(_, result)| result.is_indeterminate()));
    let warning = events
        .iter()
        .find(|event| event.level == "WARN")
        .expect("batch contract warning");
    assert_event_value(warning, "policy.type", "WrongLengthTracePolicy");
    assert_event_value(warning, "expected", "2");
    assert_event_value(warning, "actual", "0");
    assert!(!spans.iter().any(|span| span
        .values
        .get("policy.type")
        .is_some_and(|name| name == "TracePolicy")));
}

#[test]
fn passing_veto_and_grant_report_separate_phase_events() {
    let mut checker = PermissionChecker::new();
    checker.add_veto(
        PolicyBuilder::<Domain>::new("Freeze")
            .when(|_, _, _, _| false)
            .build_veto(),
    );
    checker.add_policy(TracePolicy);
    let session = EvaluationSession::empty();
    let (result, _, events) = capture_async_with_events(|| async {
        checker
            .bind(&session, &Subject, &Action, &Ctx)
            .check(&Resource { allowed: true })
            .await
    });
    assert!(result.is_granted());
    assert!(!events.iter().any(|event| event.level == "WARN"));
    let veto = events
        .iter()
        .find(|event| {
            event
                .values
                .get("policy.type")
                .is_some_and(|name| name == "Freeze")
        })
        .expect("veto event");
    assert_event_value(veto, "policy.effect", "deny");
    let grant = events
        .iter()
        .find(|event| {
            event
                .values
                .get("policy.type")
                .is_some_and(|name| name == "TracePolicy")
        })
        .expect("grant event");
    assert_event_value(grant, "policy.effect", "allow");
    assert_event_value(grant, "event.outcome", "success");
}

#[test]
fn composed_and_delegated_rule_names_and_metadata_reach_security_events() {
    use gatehouse::DelegatingPolicy;
    let mut child = PermissionChecker::new();
    child.add_policy(TracePolicy);
    let delegate = DelegatingPolicy::new(
        "NamedDelegate",
        child,
        |_: &Subject| Subject,
        |_: &Action| Action,
        |_: &Subject, _: &Action, resource: &Resource, _: &Ctx| resource.clone(),
        |_: &Subject, _: &Action, _: &Ctx| Ctx,
    )
    .with_security_rule(
        SecurityRuleMetadata::new()
            .with_name("Delegated security rule")
            .with_category("Document access")
            .with_ruleset_name("Document rules")
            .with_description("Delegated access check"),
    );
    let mut checker = PermissionChecker::new();
    checker.add_policy(
        PolicyBuilder::<Domain>::new("AlwaysGrant")
            .allow_all()
            .not(),
    );
    checker.add_delegate(delegate);
    let session = EvaluationSession::empty();
    for batch in [false, true] {
        let (results, _spans, events) = capture_async_with_events(|| async {
            let bound = checker.bind(&session, &Subject, &Action, &Ctx);
            if batch {
                bound
                    .evaluate(vec![Resource { allowed: true }])
                    .await
                    .into_iter()
                    .map(|(_, result)| result)
                    .collect::<Vec<_>>()
            } else {
                vec![bound.check(&Resource { allowed: true }).await]
            }
        });
        assert!(results[0].is_granted());
        let rule_events: Vec<_> = events
            .iter()
            .filter(|event| event.target == "gatehouse::security")
            .collect();
        let negation = rule_events
            .iter()
            .find(|event| event.values.get("policy.type").map(String::as_str) == Some("NotPolicy"))
            .expect("negation emits its public rule name");
        assert_event_value(negation, "security_rule.name", "NotPolicy");
        let delegates: Vec<_> = rule_events
            .iter()
            .filter(|event| {
                event.values.get("policy.type").map(String::as_str) == Some("NamedDelegate")
            })
            .collect();
        assert_eq!(
            delegates.len(),
            2,
            "each delegated capability emits metadata"
        );
        for event in delegates {
            assert_event_value(event, "security_rule.name", "Delegated security rule");
            assert_event_value(event, "security_rule.category", "Document access");
            assert_event_value(event, "security_rule.ruleset.name", "Document rules");
            assert_event_value(event, "security_rule.description", "Delegated access check");
        }
    }
}

#[test]
fn policies_inside_combinators_emit_their_own_rule_metadata() {
    use gatehouse::VetoPolicyExt;

    struct Rule(&'static str, bool);

    impl Rule {
        fn metadata(&self) -> SecurityRuleMetadata {
            SecurityRuleMetadata::new().with_uuid(format!("uuid-{}", self.0))
        }
    }

    #[async_trait]
    impl Policy<Domain> for Rule {
        async fn evaluate(&self, ctx: &EvalCtx<'_, Domain>) -> GrantResult {
            if self.1 {
                ctx.grant("matched")
            } else {
                ctx.not_applicable("did not match")
            }
        }
        fn policy_type(&self) -> std::borrow::Cow<'static, str> {
            self.0.into()
        }
        fn security_rule(&self) -> SecurityRuleMetadata {
            self.metadata()
        }
    }

    #[async_trait]
    impl VetoPolicy<Domain> for Rule {
        async fn evaluate(&self, ctx: &EvalCtx<'_, Domain>) -> VetoResult {
            ctx.pass("did not match")
        }
        fn policy_type(&self) -> std::borrow::Cow<'static, str> {
            self.0.into()
        }
        fn security_rule(&self) -> SecurityRuleMetadata {
            self.metadata()
        }
    }

    let combined = |name: &str| SecurityRuleMetadata::new().with_uuid(format!("uuid-{name}"));
    let mut checker = PermissionChecker::new();
    checker.add_veto(
        VetoPolicyExt::any_of(Rule("frozen", false), Rule("suspended", false))
            .named("stop")
            .with_security_rule(combined("stop")),
    );
    let unblocked = PolicyExt::not(Rule("blocked", false))
        .named("unblocked")
        .with_security_rule(combined("unblocked"));
    checker.add_policy(
        PolicyExt::and(Rule("member", true), unblocked)
            .named("access")
            .with_security_rule(combined("access")),
    );

    let session = EvaluationSession::empty();
    for batch in [false, true] {
        let (_, _, events) = capture_async_with_events(|| async {
            let bound = checker.bind(&session, &Subject, &Action, &Ctx);
            let resource = Resource { allowed: true };
            if batch {
                assert!(bound.evaluate([resource]).await[0].1.is_granted());
            } else {
                assert!(bound.check(&resource).await.is_granted());
            }
        });
        let value = |event: &CapturedEvent, field: &str| {
            event.values.get(field).cloned().unwrap_or_default()
        };
        let seen: Vec<_> = events
            .iter()
            .filter(|event| event.target == "gatehouse::security")
            .map(|event| {
                [
                    "policy.type",
                    "security_rule.uuid",
                    "policy.parent",
                    "policy.effect",
                    "event.outcome",
                ]
                .map(|field| value(event, field))
            })
            .collect();
        assert_eq!(
            seen,
            [
                ["frozen", "uuid-frozen", "stop", "deny", "failure"],
                ["suspended", "uuid-suspended", "stop", "deny", "failure"],
                ["stop", "uuid-stop", "", "deny", "failure"],
                ["member", "uuid-member", "access", "allow", "success"],
                ["blocked", "uuid-blocked", "unblocked", "allow", "failure"],
                ["unblocked", "uuid-unblocked", "access", "allow", "success"],
                ["access", "uuid-access", "", "allow", "success"],
            ],
            "batch: {batch}"
        );
    }
}

#[test]
fn a_subscriber_can_filter_security_events_by_kind_and_field() {
    install_permissive_global();
    let mut checker = PermissionChecker::new();
    checker.add_policy(TracePolicy);
    let session = EvaluationSession::empty();
    let filters: [fn(&tracing::Metadata<'_>) -> bool; 3] = [
        |_| true,
        |metadata| metadata.is_event(),
        |metadata| metadata.fields().field("policy.type").is_some(),
    ];
    for (index, filter) in filters.into_iter().enumerate() {
        let captured = CapturedTelemetry::default();
        let subscriber = Registry::default()
            .with(tracing_subscriber::filter::filter_fn(move |metadata| {
                metadata.target() == "gatehouse::security" && filter(metadata)
            }))
            .with(CaptureLayer {
                captured: captured.clone(),
            });
        tracing::subscriber::with_default(subscriber, || {
            tokio_test::block_on(async {
                let bound = checker.bind(&session, &Subject, &Action, &Ctx);
                let resource = Resource { allowed: true };
                assert!(bound.check(&resource).await.is_granted());
                let batch = bound.evaluate([resource.clone(), resource]).await;
                assert_eq!(batch.len(), 2);
            })
        });
        assert_eq!(captured.event_snapshot().len(), 3, "filter {index}");
    }
}

#[test]
fn a_malformed_batch_inside_not_reports_the_failing_child() {
    /// Returns this many results for any batch.
    struct WrongLength(usize);

    #[async_trait]
    impl Policy<Domain> for WrongLength {
        async fn evaluate(&self, ctx: &EvalCtx<'_, Domain>) -> GrantResult {
            ctx.not_applicable("no match")
        }
        async fn evaluate_batch<'item>(&self, _: &BatchEvalCtx<'item, Domain>) -> Vec<GrantResult> {
            vec![result_for(false); self.0]
        }
        fn policy_type(&self) -> std::borrow::Cow<'static, str> {
            "WrongLength".into()
        }
        fn security_rule(&self) -> SecurityRuleMetadata {
            SecurityRuleMetadata::new().with_uuid("uuid-child")
        }
    }

    for count in [0, 1, 3] {
        let mut checker = PermissionChecker::new();
        checker.add_policy(PolicyExt::not(WrongLength(count)).named("inverted"));
        let session = EvaluationSession::empty();
        let resource = Resource { allowed: true };
        let (evaluations, _, events) = capture_async_with_events(|| async {
            let bound = checker.bind(&session, &Subject, &Action, &Ctx);
            bound.evaluate([resource.clone(), resource.clone()]).await
        });
        for (_, evaluation) in &evaluations {
            evaluation.assert_indeterminate();
        }
        let children: Vec<_> = events
            .iter()
            .filter(|event| event.values.contains_key("policy.parent"))
            .collect();
        assert_eq!(children.len(), 2, "{count} results");
        for child in children {
            assert_event_value(child, "policy.parent", "inverted");
            assert_event_value(child, "policy.type", "WrongLength");
            assert_event_value(child, "security_rule.uuid", "uuid-child");
            assert_event_value(child, "event.outcome", "unknown");
        }
    }
}
