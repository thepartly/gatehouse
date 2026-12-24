//! Contract for decision records: one per decided item, describing exactly what
//! the sink chose to describe, and matching what the caller received.

use async_trait::async_trait;
use gatehouse::{
    AccessEvaluation, AuditFields, AuditSink, DecisionRecord, DelegatingPolicy, EvalCtx,
    EvaluationSession, GrantResult, Hydrator, LookupPage, LookupSource, PermissionChecker, Policy,
    PolicyBuilder, PolicyDomain,
};
use std::borrow::Cow;
use std::convert::Infallible;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

struct Documents;

impl PolicyDomain for Documents {
    type Subject = User;
    type Action = &'static str;
    type Resource = Document;
    type Context = &'static str;
}

#[derive(Clone)]
struct User {
    id: u32,
    #[allow(dead_code)]
    email: &'static str,
}

const USER: User = User {
    id: 7,
    email: "secret@example.com",
};

/// Document 0 is granted, 1 is denied, and 2 cannot be decided.
#[derive(Clone, Copy, Debug)]
struct Document(u32);

struct ByDocument;

#[async_trait]
impl Policy<Documents> for ByDocument {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Documents>) -> GrantResult {
        match ctx.resource.0 {
            0 => ctx.grant("allowed"),
            1 => ctx.not_applicable("not allowed"),
            _ => ctx.indeterminate("backend down"),
        }
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "ByDocument".into()
    }
}

#[derive(Debug)]
struct Recorded {
    id: String,
    time: SystemTime,
    checker: Option<String>,
    fields: AuditFields,
    outcome: &'static str,
    evaluation: AccessEvaluation,
}

#[derive(Default)]
struct Sink {
    issued: Mutex<u32>,
    records: Mutex<Vec<Recorded>>,
}

impl AuditSink<Documents> for Sink {
    fn decision_id(&self) -> String {
        let mut issued = self.issued.lock().unwrap();
        *issued += 1;
        format!("d{issued}")
    }
    fn describe(
        &self,
        user: &User,
        action: &&'static str,
        document: &Document,
        context: &&'static str,
    ) -> AuditFields {
        AuditFields::new(
            format!("user:{}", user.id),
            *action,
            format!("document:{}", document.0),
        )
        .with_context(*context)
    }
    fn record(&self, record: &DecisionRecord<'_>) {
        self.records.lock().unwrap().push(Recorded {
            id: record.decision_id.to_owned(),
            time: record.time,
            checker: record.checker.map(str::to_owned),
            fields: record.fields.clone(),
            outcome: record.outcome,
            evaluation: record.evaluation.clone(),
        });
    }
}

impl Sink {
    /// `(id, resource, outcome)` of everything recorded since the last call.
    fn take(&self) -> Vec<(String, String, &'static str)> {
        std::mem::take(&mut *self.records.lock().unwrap())
            .into_iter()
            .map(|record| (record.id, record.fields.resource, record.outcome))
            .collect()
    }
}

fn expected(rows: &[(&str, &str, &'static str)]) -> Vec<(String, String, &'static str)> {
    rows.iter()
        .map(|&(id, resource, outcome)| (id.into(), resource.into(), outcome))
        .collect()
}

fn audited() -> (PermissionChecker<Documents>, Arc<Sink>) {
    let sink = Arc::new(Sink::default());
    let mut checker = PermissionChecker::named("documents").with_audit_sink(sink.clone());
    checker.add_policy(ByDocument);
    (checker, sink)
}

#[tokio::test]
async fn a_single_check_records_who_what_when_and_why() {
    let (checker, sink) = audited();
    let session = EvaluationSession::empty();
    let before = SystemTime::now();
    let evaluation = checker
        .bind(&session, &USER, &"read", &"tenant:1")
        .check(&Document(0))
        .await;
    let after = SystemTime::now();

    let records = sink.records.lock().unwrap();
    let [record] = records.as_slice() else {
        panic!("expected one record: {records:?}");
    };
    assert_eq!(record.id, "d1");
    assert!(before <= record.time && record.time <= after);
    assert_eq!(record.checker.as_deref(), Some("documents"));
    assert_eq!(
        record.fields,
        AuditFields::new("user:7", "read", "document:0").with_context("tenant:1")
    );
    assert_eq!(record.outcome, "granted");
    assert_eq!(evaluation.trace().decision_id(), Some("d1"));
    // The record holds the same decision the caller received, and nothing the
    // sink left out.
    assert_eq!(
        format!("{:?}", record.evaluation),
        format!("{evaluation:?}")
    );
    assert!(!format!("{record:?}").contains("secret@example.com"));
}

#[tokio::test]
async fn replacing_the_tree_clears_the_decision_id() {
    let (checker, _sink) = audited();
    let session = EvaluationSession::empty();
    let bound = checker.bind(&session, &USER, &"read", &"");
    let denied = bound.check(&Document(1)).await;
    let granted = bound.check(&Document(0)).await;
    let mut trace = denied.trace().clone();
    assert!(trace.decision_id().is_some());
    trace.set_root(granted.trace().root().unwrap().clone());
    assert_eq!(trace.decision_id(), None);
}

#[tokio::test]
async fn errors_carry_the_decision_id() {
    let (checker, sink) = audited();
    let session = EvaluationSession::empty();
    let bound = checker.bind(&session, &USER, &"read", &"");
    for (document, id, outcome) in [(1, "d1", "denied"), (2, "d2", "indeterminate")] {
        let error = bound.authorize(&Document(document)).await.unwrap_err();
        assert_eq!(error.trace().decision_id(), Some(id));
        assert_eq!(
            sink.take(),
            expected(&[(id, &format!("document:{document}"), outcome)])
        );
    }
}

struct AllDocuments;

#[async_trait]
impl LookupSource<Documents> for AllDocuments {
    type Id = u32;
    type Error = Infallible;
    async fn lookup_page(
        &self,
        _: &User,
        _: &&'static str,
        _: &&'static str,
        _: Option<&[u8]>,
        _: NonZeroUsize,
    ) -> Result<LookupPage<u32>, Infallible> {
        Ok(LookupPage {
            ids: vec![0, 1, 2],
            next_cursor: None,
        })
    }
}

#[async_trait]
impl Hydrator<u32> for AllDocuments {
    type Resource = Document;
    type Error = Infallible;
    async fn hydrate(&self, ids: &[u32]) -> Result<Vec<Option<Document>>, Infallible> {
        Ok(ids.iter().map(|&id| Some(Document(id))).collect())
    }
}

#[tokio::test]
async fn every_list_method_records_each_item_in_order() {
    let documents = [Document(0), Document(1), Document(2)];
    let rows = [
        ("d1", "document:0", "granted"),
        ("d2", "document:1", "denied"),
        ("d3", "document:2", "indeterminate"),
    ];
    let session = EvaluationSession::empty();

    let (checker, sink) = audited();
    let bound = checker.bind(&session, &USER, &"list", &"");
    let evaluations = bound.evaluate(documents).await;
    let ids: Vec<_> = evaluations
        .iter()
        .map(|(_, evaluation)| evaluation.trace().decision_id())
        .collect();
    assert_eq!(ids, [Some("d1"), Some("d2"), Some("d3")]);
    {
        let records = sink.records.lock().unwrap();
        assert!(records.iter().all(|record| record.time == records[0].time));
    }
    assert_eq!(sink.take(), expected(&rows));

    let (checker, sink) = audited();
    let bound = checker.bind(&session, &USER, &"list", &"");
    let error = bound.try_filter(documents).await.err();
    assert!(error.is_some());
    assert_eq!(sink.take(), expected(&rows));

    let (checker, sink) = audited();
    let bound = checker.bind(&session, &USER, &"list", &"");
    let limit = NonZeroUsize::new(3).unwrap();
    let page = bound
        .lookup_page_lossy(&AllDocuments, &AllDocuments, None, limit)
        .await
        .unwrap();
    assert_eq!(page.resources.len(), 1);
    assert_eq!(sink.take(), expected(&rows));
}

#[tokio::test]
async fn a_delegated_check_is_recorded_once_by_the_parent() {
    let (child, child_sink) = audited();
    let parent_sink = Arc::new(Sink::default());
    let mut parent = PermissionChecker::<Documents>::new().with_audit_sink(parent_sink.clone());
    parent.add_delegate(DelegatingPolicy::new(
        "Child",
        child,
        User::clone,
        |action: &&'static str| *action,
        |_: &User, _: &&'static str, document: &Document, _: &&'static str| *document,
        |_: &User, _: &&'static str, context: &&'static str| *context,
    ));
    let session = EvaluationSession::empty();
    let bound = parent.clone();
    bound
        .bind(&session, &USER, &"read", &"")
        .check(&Document(0))
        .await
        .assert_granted_by("ByDocument");

    assert!(child_sink.take().is_empty());
    let records = parent_sink.records.lock().unwrap();
    assert_eq!(records.len(), 1, "a cloned checker keeps its sink");
    assert_eq!(records[0].checker, None);
}

#[tokio::test]
async fn without_a_sink_decisions_have_no_id() {
    let mut checker = PermissionChecker::<Documents>::new();
    checker.add_policy(PolicyBuilder::<Documents>::new("Everyone").allow_all());
    let session = EvaluationSession::empty();
    let evaluation = checker
        .bind(&session, &USER, &"read", &"")
        .check(&Document(0))
        .await;
    assert_eq!(evaluation.trace().decision_id(), None);
}

#[cfg(feature = "serde")]
#[tokio::test]
async fn records_serialize_as_one_flat_object() {
    #[derive(Default)]
    struct Json(Mutex<Vec<serde_json::Value>>);

    impl AuditSink<Documents> for Json {
        fn decision_id(&self) -> String {
            "d1".into()
        }
        fn describe(
            &self,
            user: &User,
            action: &&'static str,
            document: &Document,
            _: &&'static str,
        ) -> AuditFields {
            AuditFields::new(user.id.to_string(), *action, document.0.to_string())
        }
        fn record(&self, record: &DecisionRecord<'_>) {
            let mut record = record.clone();
            record.time = SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(1_234);
            let json = serde_json::to_value(record).unwrap();
            self.0.lock().unwrap().push(json);
        }
    }

    let json = Arc::new(Json::default());
    let mut checker = PermissionChecker::<Documents>::new().with_audit_sink(json.clone());
    checker.add_policy(ByDocument);
    let session = EvaluationSession::empty();
    let evaluation = checker
        .bind(&session, &USER, &"read", &"")
        .check(&Document(1))
        .await;

    assert_eq!(
        json.0.lock().unwrap()[0],
        serde_json::json!({
            "decision_id": "d1",
            "time_unix_ms": 1_234,
            "checker": null,
            "subject": "7",
            "action": "read",
            "resource": "1",
            "outcome": "denied",
            "evaluation": evaluation,
        })
    );
}
