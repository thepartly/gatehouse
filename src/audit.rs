use crate::{AccessEvaluation, PolicyDomain};
use std::time::SystemTime;

/// The caller-approved description of one authorization request.
///
/// [`AuditSink::describe`] builds it, and Gatehouse adds nothing of its own
/// from the subject, action, resource, or context. The record's evaluation also
/// carries policy reasons and rendered fact keys, which policies and
/// [`crate::FactKey::render`] control.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct AuditFields {
    /// Who asked.
    pub subject: String,
    /// What they asked to do.
    pub action: String,
    /// What they asked to do it to.
    pub resource: String,
    /// Request context worth keeping, such as a tenant or client address.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub context: Option<String>,
}

impl AuditFields {
    /// Describes a request without any context.
    pub fn new(
        subject: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
    ) -> Self {
        Self {
            subject: subject.into(),
            action: action.into(),
            resource: resource.into(),
            context: None,
        }
    }

    /// Adds request context.
    #[must_use]
    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }
}

/// One completed authorization decision: who asked, for what, when, and why the
/// answer was what it was.
///
/// The `serde` feature serializes it as one flat object, with `time` as
/// `time_unix_ms` and the complete decision tree under `evaluation`.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct DecisionRecord<'a> {
    /// The identifier from [`AuditSink::decision_id`], also available to the
    /// caller as [`crate::EvalTrace::decision_id`].
    pub decision_id: &'a str,
    /// When the decision was reached. Items of one batch share a time.
    #[cfg_attr(
        feature = "serde",
        serde(rename = "time_unix_ms", serialize_with = "unix_ms")
    )]
    pub time: SystemTime,
    /// The checker's name, if it was created with
    /// [`crate::PermissionChecker::named`].
    pub checker: Option<&'a str>,
    /// The description from [`AuditSink::describe`].
    #[cfg_attr(feature = "serde", serde(flatten))]
    pub fields: &'a AuditFields,
    /// `"granted"`, `"denied"`, or `"indeterminate"`.
    pub outcome: &'static str,
    /// The decision with its reason, policy tree, and consulted facts.
    pub evaluation: &'a AccessEvaluation,
}

#[cfg(feature = "serde")]
fn unix_ms<S: serde::Serializer>(time: &SystemTime, serializer: S) -> Result<S::Ok, S::Error> {
    let elapsed = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    serializer.serialize_u64(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

/// Receives a [`DecisionRecord`] for every decision a checker completes.
///
/// Install one with [`crate::PermissionChecker::with_audit_sink`]. Every
/// [`crate::BoundEvaluator`] method then records each item it decides, so a
/// call site cannot forget to.
///
/// The methods run inline on the task that made the decision, before the caller
/// receives it. Keep them quick and hand slow work, such as a database write,
/// to a queue.
///
/// They return nothing that could change a decision, so Gatehouse does not know
/// whether a record was stored. Report a full or closed queue from the sink,
/// and enforce it in the application if work must not proceed without a stored
/// record. A panic in a sink is not caught: it unwinds into the caller, and the
/// decisions of the whole call are lost.
///
/// ```rust
/// use gatehouse::*;
/// use std::sync::atomic::{AtomicU64, Ordering};
/// use std::sync::{Arc, Mutex};
///
/// struct User { id: u64, email: String }
/// struct Document { id: u64, owner_id: u64 }
/// struct Documents;
/// impl PolicyDomain for Documents {
///     type Subject = User;
///     type Action = &'static str;
///     type Resource = Document;
///     type Context = ();
/// }
///
/// #[derive(Default)]
/// struct AuditLog { next_id: AtomicU64, lines: Mutex<Vec<String>> }
///
/// impl AuditSink<Documents> for AuditLog {
///     fn decision_id(&self) -> String {
///         // Use a UUID or similar in production.
///         format!("decision-{}", self.next_id.fetch_add(1, Ordering::Relaxed))
///     }
///     fn describe(&self, user: &User, action: &&'static str, document: &Document, _: &()) -> AuditFields {
///         // The email is personal data, so it stays out of the record.
///         AuditFields::new(format!("user:{}", user.id), *action, format!("document:{}", document.id))
///     }
///     fn record(&self, record: &DecisionRecord<'_>) {
///         self.lines.lock().unwrap().push(format!(
///             "{} {} {} {} {}",
///             record.decision_id, record.outcome,
///             record.fields.subject, record.fields.action, record.fields.resource,
///         ));
///     }
/// }
///
/// # tokio_test::block_on(async {
/// let log = Arc::new(AuditLog::default());
/// let mut checker = PermissionChecker::<Documents>::new().with_audit_sink(log.clone());
/// checker.add_policy(
///     PolicyBuilder::<Documents>::new("Owner")
///         .when(|user, _, document, _| user.id == document.owner_id)
///         .build(),
/// );
///
/// let user = User { id: 7, email: "someone@example.com".into() };
/// let session = EvaluationSession::empty();
/// let evaluation = checker
///     .bind(&session, &user, &"read", &())
///     .check(&Document { id: 1, owner_id: 7 })
///     .await;
///
/// assert_eq!(evaluation.trace().decision_id(), Some("decision-0"));
/// assert_eq!(*log.lines.lock().unwrap(), ["decision-0 granted user:7 read document:1"]);
/// # });
/// ```
pub trait AuditSink<D: PolicyDomain>: Send + Sync {
    /// Returns a unique identifier for the next decision, such as a UUID.
    fn decision_id(&self) -> String;

    /// Chooses what the record says about the request.
    ///
    /// This is where to redact: return stable identifiers rather than personal
    /// data or credentials.
    fn describe(
        &self,
        subject: &D::Subject,
        action: &D::Action,
        resource: &D::Resource,
        context: &D::Context,
    ) -> AuditFields;

    /// Receives one completed decision.
    ///
    /// The record's evaluation includes policy reasons and rendered fact keys
    /// as the policies wrote them. [`crate::FactKey::render`] controls how a
    /// key appears.
    fn record(&self, record: &DecisionRecord<'_>);
}
