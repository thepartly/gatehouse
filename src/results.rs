use crate::{FactLoadErrorKind, FactLoadResult};
use std::borrow::Cow;
use std::fmt;

/// The type of boolean combining operation a policy might represent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum CombineOp {
    /// All inner policies must grant access.
    And,
    /// At least one inner policy must grant access.
    Or,
    /// The inner policy's decision is inverted.
    Not,
    /// A parent policy delegated the decision to another checker.
    Delegate,
    /// Any forbidding policy denies; otherwise at least one policy must
    /// grant. The root operation of [`crate::PermissionChecker`].
    DenyOverrides,
}

impl fmt::Display for CombineOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CombineOp::And => write!(f, "AND"),
            CombineOp::Or => write!(f, "OR"),
            CombineOp::Not => write!(f, "NOT"),
            CombineOp::Delegate => write!(f, "DELEGATE"),
            CombineOp::DenyOverrides => write!(f, "DENY_OVERRIDES"),
        }
    }
}

/// The decision carried by one node of a [`PolicyEvalResult`] tree.
///
/// Every node — leaf and combinator alike — carries exactly one `Decision`,
/// exposed through [`PolicyEvalResult::decision`]. Leaves map 1:1 onto their
/// variant; [`PolicyEvalResult::Combined`] stores the decision produced by its
/// combining rule, so callers never need to re-derive an aggregate outcome
/// from the children.
///
/// `Indeterminate` is the fail-closed "could not evaluate" decision: the node
/// consulted an input (typically a fact load) that was unavailable. It never
/// grants, and inside [`crate::PermissionChecker`] an `Indeterminate` from a
/// veto policy also blocks grants, because the failed policy might have
/// forbidden the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum Decision {
    /// The node grants access.
    Grant,
    /// The node neither grants nor forbids.
    NotApplicable,
    /// The node actively forbids access.
    Forbid,
    /// The node consulted an input that was unavailable and could not
    /// decide. Fail-closed: never treated as a grant.
    Indeterminate,
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Grant => write!(f, "GRANT"),
            Self::NotApplicable => write!(f, "NOT_APPLICABLE"),
            Self::Forbid => write!(f, "FORBID"),
            Self::Indeterminate => write!(f, "INDETERMINATE"),
        }
    }
}

/// Displays `text` on one line. Control, line-separator and bidirectional
/// characters are escaped, so request data inside a reason or fact key cannot
/// forge or reorder lines of a rendered trace.
struct SingleLine<'a>(&'a str);

impl fmt::Display for SingleLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let unsafe_char = |c: char| {
            c.is_control()
                || matches!(c, '\u{2028}' | '\u{2029}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        };
        for part in self.0.split_inclusive(unsafe_char) {
            match part.char_indices().next_back() {
                Some((index, last)) if unsafe_char(last) => {
                    write!(f, "{}{}", &part[..index], last.escape_default())?;
                }
                _ => f.write_str(part)?,
            }
        }
        Ok(())
    }
}

/// How a fact load that informed a policy decision resolved.
///
/// This mirrors [`crate::FactLoadResult`] without its value type, so it can be
/// recorded on the non-generic [`PolicyEvalResult`] tree and serialized into
/// audit logs. The concrete value (for example the `bool` of a relationship
/// check) is reflected by the grant/deny outcome and the node's reason, not by
/// this enum.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum FactOutcome {
    /// The fact existed.
    Found,
    /// The fact source was reached, but had no value for the key.
    Missing,
    /// The fact load failed.
    Error,
}

impl FactOutcome {
    /// Classifies a [`crate::FactLoadResult`] into the value-erased outcome.
    pub fn from_load_result<V>(result: &crate::FactLoadResult<V>) -> Self {
        match result {
            crate::FactLoadResult::Found(_) => Self::Found,
            crate::FactLoadResult::Missing => Self::Missing,
            crate::FactLoadResult::Error(_) => Self::Error,
        }
    }
}

impl fmt::Display for FactOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Found => write!(f, "found"),
            Self::Missing => write!(f, "missing"),
            Self::Error => write!(f, "error"),
        }
    }
}

/// A record that a policy consulted a fact while reaching its decision.
///
/// Fact-backed policies (such as [`crate::RebacPolicy`]) attach one of these per
/// fact lookup to their [`PolicyEvalResult::Granted`] or
/// [`PolicyEvalResult::NotApplicable`] node, so a decision's *inputs* are explained
/// alongside its outcome. Provenance is intentionally type-erased — a fact
/// name, a rendered key, an outcome, and optional detail — rather than the
/// typed [`crate::FactKey`], so it lives on the non-generic result tree and is
/// straightforward to log.
///
/// Operational fact-load telemetry (latencies, batch fan-out, cache hits) is a
/// separate concern surfaced through `tracing` spans (`gatehouse.fact_load`);
/// this type is for per-decision explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct FactProvenance {
    /// The [`crate::FactKey::NAME`] of the consulted fact (e.g. `"relationship"`).
    pub fact_name: &'static str,
    /// A human-readable rendering of the fact key that was looked up.
    pub key: String,
    /// How the load resolved.
    pub outcome: FactOutcome,
    /// Optional extra detail. For [`FactOutcome::Error`] recorded through
    /// [`Self::from_load_result`], this is
    /// [`crate::FactLoadError::audit_detail`], which withholds backend error
    /// messages that were not written for audit output.
    pub detail: Option<String>,
    /// Machine-readable classification when this provenance records a fact
    /// load error.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub error_kind: Option<FactLoadErrorKind>,
}

impl FactProvenance {
    /// Records a consulted fact from manually supplied parts.
    ///
    /// Prefer [`Self::from_load_result`] when a [`FactLoadResult`] is
    /// available. Manually constructing [`FactOutcome::Error`] through this
    /// method produces unclassified error provenance, so
    /// [`Self::error_kind`] is `None`.
    pub fn new(
        fact_name: &'static str,
        key: impl Into<String>,
        outcome: FactOutcome,
        detail: Option<String>,
    ) -> Self {
        Self {
            fact_name,
            key: key.into(),
            outcome,
            detail,
            error_kind: None,
        }
    }

    /// Records a consulted fact directly from its load result.
    ///
    /// This is the canonical constructor for fact-backed policies. It records
    /// the value-erased [`FactOutcome`], preserves a structured
    /// [`FactLoadErrorKind`], and records
    /// [`crate::FactLoadError::audit_detail`] into [`Self::detail`] without
    /// requiring every policy to repeat that mapping by hand.
    pub fn from_load_result<V>(
        fact_name: &'static str,
        key: impl Into<String>,
        result: &FactLoadResult<V>,
    ) -> Self {
        let (detail, error_kind) = match result {
            FactLoadResult::Error(error) => {
                (Some(error.audit_detail().into_owned()), Some(error.kind()))
            }
            FactLoadResult::Found(_) | FactLoadResult::Missing => (None, None),
        };

        Self {
            fact_name,
            key: key.into(),
            outcome: FactOutcome::from_load_result(result),
            detail,
            error_kind,
        }
    }
}

impl fmt::Display for FactProvenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "fact {} [{}]: {}",
            self.fact_name,
            self.outcome,
            SingleLine(&self.key)
        )?;
        if let Some(detail) = &self.detail {
            write!(f, " ({})", SingleLine(detail))?;
        }
        Ok(())
    }
}

/// The inspectable audit representation of a policy decision or aggregate.
///
/// Policies return [`crate::GrantResult`] or [`crate::VetoResult`], whose
/// constructors preserve capability boundaries. This public enum supports
/// inspection, formatting, and serialization; constructing a raw tree does not
/// grant authority and it cannot be converted into a typed policy result.
///
/// - [`PolicyEvalResult::Granted`]: Indicates that access is granted, with an optional reason.
/// - [`PolicyEvalResult::NotApplicable`]: Indicates the policy did not grant access — either its
///   predicate did not match (the policy is not applicable to this request) or it simply
///   has nothing positive to say. `NotApplicable` from one policy never overrides a sibling's grant.
/// - [`PolicyEvalResult::Forbidden`]: Indicates the policy **actively forbids** this request.
///   Inside a [`crate::PermissionChecker`] a forbid overrides every grant (deny-overrides
///   semantics). Produced by [`crate::PolicyBuilder::build_veto`] policies
///   whose predicates match, or custom [`crate::VetoPolicy`] implementations.
/// - [`PolicyEvalResult::Combined`]: Represents the aggregate result of combining multiple policies.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum PolicyEvalResult {
    /// Access granted. Contains the policy type and an optional reason.
    Granted {
        /// The name of the policy that granted access.
        ///
        /// `Cow<'static, str>` so static policy names (the common case)
        /// pass through with zero allocation; dynamic names still work via
        /// `Cow::Owned`.
        policy_type: Cow<'static, str>,
        /// An optional human-readable reason for the grant.
        reason: Option<String>,
        /// Facts the policy consulted to reach this decision. Empty for
        /// policies that are not fact-backed.
        provenance: Vec<FactProvenance>,
    },
    /// Policy did not apply. Contains the policy type and a reason.
    NotApplicable {
        /// The name of the policy that did not apply.
        policy_type: Cow<'static, str>,
        /// A human-readable reason why this policy did not grant.
        reason: String,
        /// Facts the policy consulted to reach this decision. Empty for
        /// policies that are not fact-backed.
        provenance: Vec<FactProvenance>,
    },
    /// Access actively forbidden: the policy matched and vetoes this request.
    ///
    /// Unlike [`PolicyEvalResult::NotApplicable`] ("this policy does not grant"),
    /// `Forbidden` means "this policy forbids". [`crate::PermissionChecker`]
    /// honors a forbid over any grant from sibling policies, including forbids
    /// nested inside combinator results.
    Forbidden {
        /// The name of the policy that forbids access.
        policy_type: Cow<'static, str>,
        /// A human-readable reason for the veto.
        reason: String,
        /// Facts the policy consulted to reach this decision. Empty for
        /// policies that are not fact-backed.
        provenance: Vec<FactProvenance>,
    },
    /// The policy could not be evaluated because an input it needed was
    /// unavailable — typically a fact that failed to load.
    ///
    /// Fail-closed: an indeterminate policy never grants. Unlike
    /// [`PolicyEvalResult::NotApplicable`] ("this policy does not grant"),
    /// `Indeterminate` means "this policy might have granted or forbidden,
    /// but its inputs were unavailable". [`crate::PermissionChecker`] blocks
    /// grants when a veto policy is indeterminate, and surfaces the
    /// failure as [`AccessEvaluation::Indeterminate`] so callers can map an
    /// authorization-data outage to a 5xx instead of a 403.
    Indeterminate {
        /// The name of the policy that could not be evaluated.
        policy_type: Cow<'static, str>,
        /// A human-readable reason describing the unavailable input.
        reason: String,
        /// Facts the policy consulted to reach this decision. By convention
        /// at least one entry has [`FactOutcome::Error`], though custom
        /// policies may leave this empty and explain via `reason`.
        provenance: Vec<FactProvenance>,
    },
    /// Combined result from multiple policy evaluations.
    /// Contains the policy type, the combining operation ([`CombineOp`]),
    /// a list of child evaluation results, and the aggregate decision.
    Combined {
        /// The aggregate's name: a combinator's type name (e.g.
        /// `"AndPolicy"`) or the name given with `named`, a delegate's name,
        /// or the checker root's name.
        policy_type: Cow<'static, str>,
        /// The boolean operation used to combine child results.
        operation: CombineOp,
        /// The individual results from each child policy.
        children: Vec<PolicyEvalResult>,
        /// The aggregate decision after applying the combining operation.
        decision: Decision,
        /// Facts consulted directly by this aggregate policy.
        provenance: Vec<FactProvenance>,
    },
}

/// The complete result of a permission evaluation.
/// Contains both the final decision and a detailed trace for debugging.
///
/// ### Evaluation Tracing
///
/// The permission system provides detailed tracing of policy decisions:
/// ```rust
/// # use gatehouse::*;
/// # use uuid::Uuid;
/// #
/// # // Define simple types for the example
/// # #[derive(Debug, Clone)]
/// # struct User { id: Uuid }
/// # #[derive(Debug, Clone)]
/// # struct Document { id: Uuid }
/// # #[derive(Debug, Clone)]
/// # struct ReadAction;
/// # #[derive(Debug, Clone)]
/// # struct EmptyContext;
/// #
/// # async fn example() -> AccessEvaluation {
/// #     struct Documents;
/// #     impl PolicyDomain for Documents {
/// #         type Subject = User;
/// #         type Action = ReadAction;
/// #         type Resource = Document;
/// #         type Context = EmptyContext;
/// #     }
/// #     let checker = PermissionChecker::<Documents>::new();
/// #     let user = User { id: Uuid::new_v4() };
/// #     let document = Document { id: Uuid::new_v4() };
/// #     let session = EvaluationSession::empty();
/// #     checker.bind(&session, &user, &ReadAction, &EmptyContext).check(&document).await
/// # }
/// #
/// # tokio_test::block_on(async {
/// let result = example().await;
///
/// match result {
///     AccessEvaluation::Granted { policy_type, reason, trace, .. } => {
///         println!("Access granted by {}: {:?}", policy_type, reason);
///         println!("Full evaluation trace:\n{}", trace.format());
///     }
///     AccessEvaluation::Denied { reason, trace, .. } => {
///         println!("Access denied: {}", reason);
///         println!("Full evaluation trace:\n{}", trace.format());
///     }
///     AccessEvaluation::Indeterminate { reason, trace, .. } => {
///         println!("Could not evaluate access: {}", reason);
///         println!("Full evaluation trace:\n{}", trace.format());
///     }
///     _ => {
///         println!("Access denied: unknown decision variant");
///     }
/// }
/// # });
/// ```
///
/// ### Decisions come only from evaluation
///
/// The variants of `AccessEvaluation` and [`AccessError`], and the
/// [`FilterError`] and [`crate::LookupAuthorizedPage`] structs, are
/// `#[non_exhaustive]`. Code outside this crate can read and match them but
/// cannot construct them, so each value was produced by a
/// [`crate::PermissionChecker`] evaluating policies. This is a statement
/// about provenance, not trust: the policies may be anything, and the owner
/// of a value can still write to its public fields.
///
/// ```compile_fail,E0639
/// use gatehouse::{AccessEvaluation, EvalTrace};
/// let forged = AccessEvaluation::Granted {
///     policy_type: "Forged".into(),
///     reason: None,
///     trace: EvalTrace::new(),
/// };
/// ```
///
/// ```compile_fail,E0639
/// use gatehouse::{AccessError, EvalTrace};
/// let forged = AccessError::Denied {
///     reason: "forged".into(),
///     trace: EvalTrace::new(),
/// };
/// ```
///
/// ```compile_fail,E0639
/// let forged = gatehouse::LookupAuthorizedPage::<u32> {
///     resources: vec![1],
///     next_cursor: None,
/// };
/// ```
///
/// ```compile_fail,E0639
/// let forged = gatehouse::FilterError::<u32> { evaluations: Vec::new() };
/// ```
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
#[must_use = "inspect the authorization decision or propagate it with into_result()?"]
pub enum AccessEvaluation {
    /// Access was granted.
    #[non_exhaustive]
    Granted {
        /// The policy that decided the grant; see
        /// [`AccessEvaluation::granted_policy_type`]. `Cow<'static, str>` for the
        /// same reason as on [`PolicyEvalResult`]: static names pass
        /// through with zero allocation.
        policy_type: Cow<'static, str>,
        /// Optional reason for granting
        reason: Option<String>,
        /// Full evaluation trace including any rejected policies
        trace: EvalTrace,
    },
    /// Access was denied.
    #[non_exhaustive]
    Denied {
        /// The complete evaluation trace showing all policy decisions
        trace: EvalTrace,
        /// Summary reason for denial
        reason: String,
    },
    /// The evaluation could not reach a decision: a policy that mattered was
    /// [`PolicyEvalResult::Indeterminate`] and no veto fired.
    ///
    /// Fail-closed: this is never a grant. It is distinct from
    /// [`AccessEvaluation::Denied`] so callers can map "authorization inputs
    /// were unavailable" (usually a 5xx and a retry) differently from "the
    /// policies decided against this request" (a 403). Produced when a
    /// veto policy was indeterminate (its potential veto is unresolved, so a
    /// grant cannot be released), or when no policy granted and at least one
    /// grant policy was indeterminate (it might have granted).
    ///
    /// The classified fact-load failures are in the trace; use
    /// [`Self::fact_load_errors`] to collect them and
    /// [`FactProvenance::error_kind`] to distinguish transient backend
    /// failures from permanent wiring bugs.
    #[non_exhaustive]
    Indeterminate {
        /// The complete evaluation trace showing all policy decisions
        trace: EvalTrace,
        /// Summary reason naming the policy that could not be evaluated
        reason: String,
    },
}

/// A non-grant decision with its full audit evidence.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub enum AccessError {
    /// Authorization completed and denied access.
    #[non_exhaustive]
    Denied {
        /// Summary reason for the denial.
        reason: String,
        /// Complete evaluation evidence.
        trace: EvalTrace,
    },
    /// Authorization could not be decided.
    #[non_exhaustive]
    Indeterminate {
        /// Summary reason for the unresolved decision.
        reason: String,
        /// Complete evaluation evidence, including fact errors.
        trace: EvalTrace,
    },
}

impl AccessError {
    /// Returns the complete audit trace.
    pub fn trace(&self) -> &EvalTrace {
        match self {
            Self::Denied { trace, .. } | Self::Indeterminate { trace, .. } => trace,
        }
    }

    /// Returns all recorded fact failures, including failures in child policies.
    pub fn fact_load_errors(&self) -> Vec<&FactProvenance> {
        let mut errors = Vec::new();
        if let Some(root) = self.trace().root() {
            collect_fact_load_errors(root, &mut errors);
        }
        errors
    }
}

impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied { reason, .. } => write!(f, "access denied: {}", SingleLine(reason)),
            Self::Indeterminate { reason, .. } => {
                write!(f, "authorization indeterminate: {}", SingleLine(reason))
            }
        }
    }
}

impl std::error::Error for AccessError {}

/// An authorization batch containing at least one indeterminate decision.
///
/// No partial authorized list is returned. The original items and every
/// decision remain available in input order for inspection or recovery.
#[non_exhaustive]
pub struct FilterError<T> {
    /// All input items paired with their completed evaluations.
    pub evaluations: Vec<(T, AccessEvaluation)>,
}

impl<T> fmt::Debug for FilterError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(
                self.evaluations
                    .iter()
                    .enumerate()
                    .map(|(index, (_, evaluation))| (index, evaluation)),
            )
            .finish()
    }
}

impl<T> FilterError<T> {
    /// Iterates over the original items whose authorization could not be decided.
    pub fn indeterminate(&self) -> impl Iterator<Item = (&T, &AccessEvaluation)> {
        self.evaluations
            .iter()
            .filter(|(_, evaluation)| evaluation.is_indeterminate())
            .map(|(item, evaluation)| (item, evaluation))
    }
}

impl<T> fmt::Display for FilterError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("could not determine authorization for every item")
    }
}

impl<T> std::error::Error for FilterError<T> {}

/// Walks a [`PolicyEvalResult`] tree looking for a `NotApplicable`
/// leaf whose `policy_type` equals `expected`. Used by
/// [`AccessEvaluation::assert_not_applicable_by`].
fn leaf_not_applicable_matches(node: &PolicyEvalResult, expected: &str) -> bool {
    match node {
        PolicyEvalResult::NotApplicable { policy_type, .. } => policy_type.as_ref() == expected,
        PolicyEvalResult::Granted { .. }
        | PolicyEvalResult::Forbidden { .. }
        | PolicyEvalResult::Indeterminate { .. } => false,
        PolicyEvalResult::Combined { children, .. } => children
            .iter()
            .any(|child| leaf_not_applicable_matches(child, expected)),
    }
}

/// Names the decisive spine of a checker-produced trace. Only a checker's
/// deny-overrides root is searched, so a hand-built trace attributes nothing.
fn decisive_path<'a, I>(trace: &'a EvalTrace, nodes: fn(&'a PolicyEvalResult) -> I) -> Vec<&'a str>
where
    I: Iterator<Item = &'a PolicyEvalResult>,
{
    match trace.root() {
        Some(
            root @ PolicyEvalResult::Combined {
                operation: CombineOp::DenyOverrides,
                ..
            },
        ) => nodes(root).map(PolicyEvalResult::policy_type).collect(),
        _ => Vec::new(),
    }
}

/// Collects every [`FactProvenance`] with [`FactOutcome::Error`] from a
/// result tree (leaves and combinator children).
fn collect_fact_load_errors<'a>(node: &'a PolicyEvalResult, out: &mut Vec<&'a FactProvenance>) {
    out.extend(
        node.provenance()
            .iter()
            .filter(|fact| fact.outcome == FactOutcome::Error),
    );
    if let PolicyEvalResult::Combined { children, .. } = node {
        for child in children {
            collect_fact_load_errors(child, out);
        }
    }
}

fn trace_has_fact_load_error(node: &PolicyEvalResult) -> bool {
    node.provenance()
        .iter()
        .any(|fact| fact.outcome == FactOutcome::Error)
        || matches!(node, PolicyEvalResult::Combined { children, .. } if children.iter().any(trace_has_fact_load_error))
}

impl AccessEvaluation {
    /// Whether access was granted
    pub fn is_granted(&self) -> bool {
        matches!(self, Self::Granted { .. })
    }

    /// Whether the evaluation was [`AccessEvaluation::Indeterminate`]:
    /// a non-grant caused by unavailable authorization inputs rather than
    /// by the policies deciding against the request.
    ///
    /// This is the structural, causal signal for mapping authorization
    /// infrastructure failures to a 5xx. Compare
    /// [`Self::denied_due_to_fact_load_error`], which is a coarser
    /// any-error-in-trace scan.
    pub fn is_indeterminate(&self) -> bool {
        matches!(self, Self::Indeterminate { .. })
    }

    /// Returns the evaluation trace regardless of outcome.
    ///
    /// Every variant carries an [`EvalTrace`]; this accessor saves callers
    /// the `match` when they only need the trace — typically to render it
    /// with [`EvalTrace::format`] for logs or debugging output.
    pub fn trace(&self) -> &EvalTrace {
        match self {
            Self::Granted { trace, .. }
            | Self::Denied { trace, .. }
            | Self::Indeterminate { trace, .. } => trace,
        }
    }

    pub(crate) fn set_decision_id(&mut self, id: String) {
        match self {
            Self::Granted { trace, .. }
            | Self::Denied { trace, .. }
            | Self::Indeterminate { trace, .. } => trace.decision_id = Some(id.into()),
        }
    }

    pub(crate) fn outcome(&self) -> &'static str {
        match self {
            Self::Granted { .. } => "granted",
            Self::Denied { .. } => "denied",
            Self::Indeterminate { .. } => "indeterminate",
        }
    }

    /// Returns the name of the policy that decided a grant.
    ///
    /// This is the deciding policy, not necessarily the registered one: a
    /// grant through [`crate::OrPolicy`] or a delegate names the child that
    /// granted, while [`crate::AndPolicy`] and [`crate::NotPolicy`] are named
    /// themselves. [`Self::forbidden_by`] follows the same rule for vetoes.
    /// Use [`Self::grant_path`] for the chain the grant passed through; its
    /// first entry is the registered policy.
    ///
    /// Policy names are labels chosen by whoever built the policy. They are
    /// not unique, and a child checker behind a delegate can use the same
    /// name as a parent policy, so branch on names only where you control
    /// every policy that could produce them.
    pub fn granted_policy_type(&self) -> Option<&str> {
        match self {
            Self::Granted { policy_type, .. } => Some(policy_type),
            Self::Denied { .. } | Self::Indeterminate { .. } => None,
        }
    }

    /// Returns the policy names from the registered policy down to the one
    /// that decided a grant, outermost first. Empty for non-grants.
    ///
    /// The first entry is the policy registered with the checker, the last is
    /// [`Self::granted_policy_type`], and any between are the delegates and
    /// combinators the grant passed through. Checker roots, including the
    /// child checker inside a delegate, are omitted. The path ends at a
    /// conjunction ([`crate::AndPolicy`]) or inversion
    /// ([`crate::NotPolicy`]), which decides as a whole.
    pub fn grant_path(&self) -> Vec<&str> {
        match self {
            Self::Granted { trace, .. } => decisive_path(trace, PolicyEvalResult::grant_nodes),
            Self::Denied { .. } | Self::Indeterminate { .. } => Vec::new(),
        }
    }

    /// Returns the summary denial reason when the evaluation was a denial.
    ///
    /// Mirrors [`Self::granted_policy_type`] for the denied case. Returns
    /// `None` for [`AccessEvaluation::Indeterminate`]; use
    /// [`Self::indeterminate_reason`] for that variant.
    pub fn denied_reason(&self) -> Option<&str> {
        match self {
            Self::Denied { reason, .. } => Some(reason),
            Self::Granted { .. } | Self::Indeterminate { .. } => None,
        }
    }

    /// Returns the summary reason when the evaluation was
    /// [`AccessEvaluation::Indeterminate`].
    ///
    /// Mirrors [`Self::denied_reason`] for the indeterminate case.
    pub fn indeterminate_reason(&self) -> Option<&str> {
        match self {
            Self::Indeterminate { reason, .. } => Some(reason),
            Self::Granted { .. } | Self::Denied { .. } => None,
        }
    }

    /// Returns the name of the policy whose forbid caused this denial, if
    /// the denial was a deny-overrides veto rather than a plain
    /// "no policy granted" outcome.
    ///
    /// Useful for distinguishing "actively blocked" (suspension, legal
    /// hold) from "no grant matched" — for example to map the former to a
    /// distinct HTTP status or audit event. Returns `None` for grants and
    /// for ordinary denials.
    ///
    /// This names the policy that decided the veto. A veto through
    /// [`crate::AnyOfVeto`] or a delegate names the child that forbade;
    /// [`crate::AllOfVeto`] forbids only when every child does, so it is
    /// named itself. Use [`Self::forbidden_path`] for the full chain.
    pub fn forbidden_by(&self) -> Option<&str> {
        self.forbidden_path().last().copied()
    }

    /// Returns the policy names from the registered veto down to the one
    /// that decided it, outermost first. Empty unless a veto caused the
    /// denial.
    ///
    /// Mirrors [`Self::grant_path`]; [`Self::forbidden_by`] is the last entry.
    pub fn forbidden_path(&self) -> Vec<&str> {
        match self {
            // Grants have no veto; an indeterminate evaluation means no
            // forbid was observed (an observed forbid produces `Denied`).
            Self::Denied { trace, .. } => decisive_path(trace, PolicyEvalResult::forbid_nodes),
            Self::Granted { .. } | Self::Indeterminate { .. } => Vec::new(),
        }
    }

    /// Returns every fact provenance entry with [`FactOutcome::Error`]
    /// found anywhere in the evaluation trace.
    ///
    /// Empty for grants that never hit a load failure, and for denials
    /// whose consulted facts were only [`FactOutcome::Found`] or
    /// [`FactOutcome::Missing`]. Fact-backed policies (for example
    /// [`crate::RebacPolicy`]) attach load failures as provenance on their
    /// not-applicable leaves; this helper walks the whole tree so callers
    /// do not need to destructure combinators by hand.
    ///
    /// Use this when you need the error classification (via
    /// [`FactProvenance::error_kind`]) and audit-safe detail rather than a
    /// simple boolean — see
    /// [`Self::denied_due_to_fact_load_error`] for the yes/no form.
    pub fn fact_load_errors(&self) -> Vec<&FactProvenance> {
        let mut errors = Vec::new();
        if let Some(root) = self.trace().root() {
            collect_fact_load_errors(root, &mut errors);
        }
        errors
    }

    /// Returns `true` when this evaluation is a **non-grant** and at least
    /// one policy leaf in the trace consulted a fact that failed to load
    /// ([`FactOutcome::Error`]).
    ///
    /// Deprecated: use [`Self::is_indeterminate`]. Since the decision model
    /// gained a structural [`AccessEvaluation::Indeterminate`] variant,
    /// "could not evaluate" is a first-class, causal outcome:
    ///
    /// ```rust
    /// # use gatehouse::*;
    /// # fn handle(evaluation: AccessEvaluation) -> u16 {
    /// if evaluation.is_granted() {
    ///     200
    /// } else if evaluation.forbidden_by().is_some() {
    ///     403 // active veto — check before the infrastructure signal
    /// } else if evaluation.is_indeterminate() {
    ///     503 // authorization inputs unavailable — structural signal
    /// } else {
    ///     403
    /// }
    /// # }
    /// ```
    ///
    /// This helper remains an **any-error-in-trace** scan, not a causal
    /// check: it does not prove the load failure was the reason for the
    /// denial (a policy may record a load error yet deny for ordinary
    /// reasons). A settled aggregate may retain failed facts from an
    /// inconclusive child without itself being indeterminate. Use
    /// [`Self::fact_load_errors`] when you need the failed loads
    /// themselves.
    #[deprecated(
        since = "0.6.0",
        note = "use is_indeterminate() for the structural signal, or fact_load_errors() to inspect failed loads; this any-error-in-trace scan will be removed in 0.7"
    )]
    pub fn denied_due_to_fact_load_error(&self) -> bool {
        match self {
            Self::Denied { trace, .. } | Self::Indeterminate { trace, .. } => {
                trace.root().is_some_and(trace_has_fact_load_error)
            }
            Self::Granted { .. } => false,
        }
    }

    /// Test helper: panic unless the evaluation is `Granted` and the
    /// granting policy's name matches `expected`.
    ///
    /// Intended for policy unit tests that would otherwise hand-roll a
    /// pattern match over the evaluation. Prefer this over destructuring
    /// when the test's only assertion is "policy X granted access."
    ///
    /// ```rust
    /// # use gatehouse::*;
    /// # tokio_test::block_on(async {
    /// # struct Domain;
    /// # impl PolicyDomain for Domain {
    /// #     type Subject = ();
    /// #     type Action = ();
    /// #     type Resource = ();
    /// #     type Context = ();
    /// # }
    /// # let mut checker = PermissionChecker::<Domain>::new();
    /// # checker.add_policy(PolicyBuilder::<Domain>::new("AllowAll").allow_all());
    /// # let session = EvaluationSession::empty();
    /// # let evaluation = checker.bind(&session, &(), &(), &()).check(&()).await;
    /// evaluation.assert_granted_by("AllowAll");
    /// # });
    /// ```
    #[track_caller]
    pub fn assert_granted_by(&self, expected: &str) {
        match self {
            Self::Granted { policy_type, .. } => {
                assert_eq!(
                    policy_type.as_ref(),
                    expected,
                    "expected grant by policy `{expected}`, but the grant came from `{policy_type}`"
                );
            }
            Self::Denied { reason, .. } => {
                panic!("expected grant by policy `{expected}`, but access was denied: {reason}");
            }
            Self::Indeterminate { reason, .. } => {
                panic!(
                    "expected grant by policy `{expected}`, but the evaluation was \
                     indeterminate: {reason}"
                );
            }
        }
    }

    /// Test helper: panic unless the evaluation is `Denied`.
    ///
    /// An [`AccessEvaluation::Indeterminate`] outcome also panics: it is a
    /// non-grant, but it means the policies could not be evaluated rather
    /// than that they decided against the request. Use
    /// [`Self::assert_indeterminate`] for that case, and
    /// [`Self::assert_denied_with_reason_containing`] when you also
    /// need to assert on the denial reason.
    #[track_caller]
    pub fn assert_denied(&self) {
        match self {
            Self::Denied { .. } => {}
            Self::Granted {
                policy_type,
                reason,
                ..
            } => {
                panic!(
                    "expected denial, but access was granted by `{policy_type}`{}",
                    reason
                        .as_ref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default()
                );
            }
            Self::Indeterminate { reason, .. } => {
                panic!("expected denial, but the evaluation was indeterminate: {reason}");
            }
        }
    }

    /// Test helper: panic unless the evaluation is
    /// [`AccessEvaluation::Indeterminate`].
    #[track_caller]
    pub fn assert_indeterminate(&self) {
        match self {
            Self::Indeterminate { .. } => {}
            Self::Granted { policy_type, .. } => {
                panic!(
                    "expected an indeterminate evaluation, but access was granted by \
                     `{policy_type}`"
                );
            }
            Self::Denied { reason, .. } => {
                panic!("expected an indeterminate evaluation, but access was denied: {reason}");
            }
        }
    }

    /// Test helper: panic unless the evaluation is `Denied` and the
    /// **top-level summary** denial reason contains `needle`.
    ///
    /// `needle` is matched against the single string on
    /// [`AccessEvaluation::Denied`] — a summary like
    /// `"All policies denied access"`, not the per-policy reasons
    /// inside the trace tree. For a multi-policy checker, asserting
    /// on a specific policy's reason needs [`Self::assert_trace_contains`]
    /// or [`Self::assert_not_applicable_by`].
    ///
    /// Substring match keeps tests resilient to minor reason-string
    /// rewording. For exact-match assertions, inspect
    /// [`Self::denied_reason`] directly.
    #[track_caller]
    pub fn assert_denied_with_reason_containing(&self, needle: &str) {
        match self {
            Self::Denied { reason, .. } => {
                assert!(
                    reason.contains(needle),
                    "expected summary denial reason to contain `{needle}`, got `{reason}`"
                );
            }
            Self::Granted { policy_type, .. } => {
                panic!(
                    "expected denial containing `{needle}`, but access was granted by `{policy_type}`"
                );
            }
            Self::Indeterminate { reason, .. } => {
                panic!(
                    "expected denial containing `{needle}`, but the evaluation was \
                     indeterminate: {reason}"
                );
            }
        }
    }

    /// Test helper: panic unless the evaluation is `Denied` and some
    /// `NotApplicable` leaf in the trace tree was produced by a policy whose
    /// name matches `expected`.
    ///
    /// Symmetric with [`Self::assert_granted_by`] but walks the trace
    /// rather than checking the top-level decision, because an ordinary final
    /// denial has no single denying policy: every policy in the checker declined
    /// to grant. Use this to assert that policy `expected` actually fired and
    /// was not applicable. Use [`Self::assert_forbidden_by`] for active vetoes.
    ///
    /// ```rust
    /// # use gatehouse::*;
    /// # tokio_test::block_on(async {
    /// # struct Domain;
    /// # impl PolicyDomain for Domain {
    /// #     type Subject = ();
    /// #     type Action = ();
    /// #     type Resource = ();
    /// #     type Context = ();
    /// # }
    /// # let mut checker = PermissionChecker::<Domain>::new();
    /// # checker.add_policy(
    /// #     PolicyBuilder::<Domain>::new("StaffOnly")
    /// #         .subjects(|_: &()| false)
    /// #         .build(),
    /// # );
    /// # let session = EvaluationSession::empty();
    /// # let evaluation = checker.bind(&session, &(), &(), &()).check(&()).await;
    /// evaluation.assert_not_applicable_by("StaffOnly");
    /// # });
    /// ```
    #[track_caller]
    pub fn assert_not_applicable_by(&self, expected: &str) {
        match self {
            Self::Granted { policy_type, .. } => {
                panic!(
                    "expected not-applicable by policy `{expected}`, but access was granted by `{policy_type}`"
                );
            }
            Self::Indeterminate { reason, .. } => {
                panic!(
                    "expected not-applicable by policy `{expected}`, but the evaluation was \
                     indeterminate: {reason}"
                );
            }
            Self::Denied { trace, .. } => {
                let Some(root) = trace.root() else {
                    panic!("expected not-applicable by `{expected}`, but the trace is empty");
                };
                if !leaf_not_applicable_matches(root, expected) {
                    panic!(
                        "expected a not-applicable leaf for policy `{expected}` in the trace; \
                         got:\n{}",
                        trace.format()
                    );
                }
            }
        }
    }

    /// Test helper: panic unless the evaluation is `Denied` *because of a
    /// forbid* by the policy named `expected`.
    ///
    /// Stronger than [`Self::assert_not_applicable_by`]: this asserts the denial
    /// was a deny-overrides veto attributed to `expected` (via
    /// [`Self::forbidden_by`]), not merely that `expected` appears as a
    /// not-applicable leaf somewhere in the trace.
    ///
    /// ```rust
    /// # use gatehouse::*;
    /// # tokio_test::block_on(async {
    /// # struct Domain;
    /// # impl PolicyDomain for Domain {
    /// #     type Subject = ();
    /// #     type Action = ();
    /// #     type Resource = ();
    /// #     type Context = ();
    /// # }
    /// # let mut checker = PermissionChecker::<Domain>::new();
    /// # checker.add_policy(PolicyBuilder::<Domain>::new("AllowAll").allow_all());
    /// # checker.add_veto(
    /// #     PolicyBuilder::<Domain>::new("GlobalFreeze")
    /// #         .forbid_all(),
    /// # );
    /// # let session = EvaluationSession::empty();
    /// # let evaluation = checker.bind(&session, &(), &(), &()).check(&()).await;
    /// evaluation.assert_forbidden_by("GlobalFreeze");
    /// # });
    /// ```
    #[track_caller]
    pub fn assert_forbidden_by(&self, expected: &str) {
        match self {
            Self::Granted { policy_type, .. } => {
                panic!(
                    "expected forbid by policy `{expected}`, but access was granted by `{policy_type}`"
                );
            }
            Self::Indeterminate { reason, .. } => {
                panic!(
                    "expected forbid by policy `{expected}`, but the evaluation was \
                     indeterminate: {reason}"
                );
            }
            Self::Denied { .. } => match self.forbidden_by() {
                Some(actual) => assert_eq!(
                    actual, expected,
                    "expected forbid by policy `{expected}`, but the forbid came from `{actual}`"
                ),
                None => panic!(
                    "expected forbid by policy `{expected}`, but the denial was not a forbid; \
                     got:\n{}",
                    self.display_trace()
                ),
            },
        }
    }

    /// Test helper: panic unless `needle` appears anywhere in the
    /// formatted evaluation trace.
    ///
    /// Substring match against the string produced by
    /// [`Self::display_trace`], which includes every per-policy
    /// reason (granted and denied) the checker actually evaluated.
    /// Use this when the assertion is "some policy in the trace
    /// produced this specific reason" — the per-policy reasons live
    /// in the trace, not on the top-level summary that
    /// [`Self::assert_denied_with_reason_containing`] inspects.
    #[track_caller]
    pub fn assert_trace_contains(&self, needle: &str) {
        let rendered = self.display_trace();
        assert!(
            rendered.contains(needle),
            "expected evaluation trace to contain `{needle}`; got:\n{rendered}"
        );
    }

    /// Converts the evaluation into a `Result`, mapping denial and indeterminate
    /// into the same reason-only error callback. Prefer [`Self::into_result`]
    /// when callers need to distinguish those outcomes.
    ///
    /// `error_fn` receives the denial reason string and should return your
    /// application's error type.
    ///
    /// Note that this uses the summary denial reason stored on
    /// [`AccessEvaluation::Denied`], not the individual child policy reasons from the
    /// trace tree. If you need the per-policy reasons, inspect [`EvalTrace`] first.
    ///
    /// ```rust
    /// # use gatehouse::*;
    /// # #[derive(Debug, Clone)]
    /// # struct User;
    /// # #[derive(Debug, Clone)]
    /// # struct Resource;
    /// # #[derive(Debug, Clone)]
    /// # struct Action;
    /// # #[derive(Debug, Clone)]
    /// # struct Ctx;
    /// # struct Domain;
    /// # impl PolicyDomain for Domain {
    /// #     type Subject = User;
    /// #     type Action = Action;
    /// #     type Resource = Resource;
    /// #     type Context = Ctx;
    /// # }
    /// # tokio_test::block_on(async {
    /// let checker = PermissionChecker::<Domain>::new();
    /// let session = EvaluationSession::empty();
    /// let result = checker.bind(&session, &User, &Action, &Ctx).check(&Resource).await;
    ///
    /// // Map a denial into a standard error:
    /// let outcome: Result<(), String> = result.to_result(|reason| reason.to_string());
    /// assert!(outcome.is_err());
    /// # });
    /// ```
    pub fn to_result<E>(&self, error_fn: impl FnOnce(&str) -> E) -> Result<(), E> {
        match self {
            Self::Granted { .. } => Ok(()),
            // Indeterminate is fail-closed: it maps to an error like a
            // denial. Callers that want to surface it differently (e.g.
            // as a 5xx) should branch on `is_indeterminate()` first.
            Self::Denied { reason, .. } | Self::Indeterminate { reason, .. } => {
                Err(error_fn(reason))
            }
        }
    }

    /// Converts a decision to a typed error, retaining the reason and complete audit trace.
    ///
    /// Unlike [`Self::to_result`], this distinguishes a definite denial from an
    /// inability to evaluate authorization. Map [`AccessError::Denied`] to a
    /// forbidden response and [`AccessError::Indeterminate`] to an appropriate
    /// service error in application code.
    ///
    /// ```
    /// use gatehouse::*;
    /// # struct Unit;
    /// # impl PolicyDomain for Unit {
    /// #     type Subject = ();
    /// #     type Action = ();
    /// #     type Resource = ();
    /// #     type Context = ();
    /// # }
    /// struct BackendDown;
    ///
    /// #[async_trait::async_trait]
    /// impl Policy<Unit> for BackendDown {
    ///     async fn evaluate(&self, _ctx: &EvalCtx<'_, Unit>) -> GrantResult {
    ///         GrantResult::indeterminate("BackendDown", "relationship backend unavailable")
    ///     }
    ///     fn policy_type(&self) -> std::borrow::Cow<'static, str> {
    ///         "BackendDown".into()
    ///     }
    /// }
    ///
    /// # tokio_test::block_on(async {
    /// let mut checker = PermissionChecker::<Unit>::new();
    /// checker.add_policy(BackendDown);
    /// let session = EvaluationSession::empty();
    /// let evaluation = checker.bind(&session, &(), &(), &()).check(&()).await;
    /// let status = match evaluation.into_result() {
    ///     Ok(()) => 200,
    ///     Err(AccessError::Denied { .. }) => 403,
    ///     Err(_) => 503,
    /// };
    /// assert_eq!(status, 503);
    /// # });
    /// ```
    pub fn into_result(self) -> Result<(), AccessError> {
        match self {
            Self::Granted { .. } => Ok(()),
            Self::Denied { reason, trace } => Err(AccessError::Denied { reason, trace }),
            Self::Indeterminate { reason, trace } => {
                Err(AccessError::Indeterminate { reason, trace })
            }
        }
    }

    /// Returns a human-readable string containing both the decision headline
    /// and the full evaluation trace tree.
    ///
    /// Useful for logging or debugging. The output includes the `Display`
    /// representation (e.g. `[GRANTED] by AdminPolicy - User is admin`)
    /// followed by the indented trace from [`EvalTrace::format`].
    pub fn display_trace(&self) -> String {
        // If there's an actual tree to show, add it. Otherwise, fallback.
        let trace_str = self.trace().format();
        if trace_str == "No evaluation trace available" {
            format!("{}\n(No evaluation trace available)", self)
        } else {
            format!("{}\nEvaluation Trace:\n{}", self, trace_str)
        }
    }
}

/// A concise line about the final decision.
impl fmt::Display for AccessEvaluation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Granted {
                policy_type,
                reason,
                trace: _,
            } => {
                // Headline
                match reason {
                    Some(r) => write!(
                        f,
                        "[GRANTED] by {} - {}",
                        SingleLine(policy_type),
                        SingleLine(r)
                    ),
                    None => write!(f, "[GRANTED] by {}", SingleLine(policy_type)),
                }
            }
            Self::Denied { reason, trace: _ } => {
                write!(f, "[Denied] - {}", SingleLine(reason))
            }
            Self::Indeterminate { reason, trace: _ } => {
                write!(f, "[INDETERMINATE] - {}", SingleLine(reason))
            }
        }
    }
}

/// A tree of [`PolicyEvalResult`] nodes capturing every policy decision made
/// during an access evaluation.
///
/// Returned as part of [`AccessEvaluation`]. Use [`EvalTrace::format`] to render
/// a human-readable tree, useful for debugging and audit logging.
///
/// The tree records policy *decisions*. The *inputs* that informed a decision —
/// the facts a fact-backed policy consulted — are attached to the individual
/// [`PolicyEvalResult`] nodes as [`FactProvenance`] and rendered inline by
/// [`EvalTrace::format`]. Operational fact-load telemetry (latency, batch
/// fan-out, cache hits) is a separate concern surfaced through `tracing` spans
/// (`gatehouse.fact_load`), not through this tree.
///
/// # Example
///
/// ```rust
/// # use gatehouse::*;
/// // An empty trace produces a fallback message:
/// let empty = EvalTrace::new();
/// assert_eq!(empty.format(), "No evaluation trace available");
///
/// // A trace built from a policy result renders a decision tree:
/// let trace = EvalTrace::with_root(PolicyEvalResult::granted(
///     "AdminPolicy",
///     Some("User is admin".into()),
/// ));
/// assert!(trace.format().contains("AdminPolicy GRANTED"));
/// ```
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct EvalTrace {
    root: Option<PolicyEvalResult>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    // `Box<str>` keeps `AccessError` below clippy's `result_large_err` limit.
    decision_id: Option<Box<str>>,
}

impl EvalTrace {
    /// Creates an empty trace with no evaluation results.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a trace with the given [`PolicyEvalResult`] as the root node.
    pub fn with_root(result: PolicyEvalResult) -> Self {
        Self {
            root: Some(result),
            decision_id: None,
        }
    }

    /// Sets (or replaces) the root node of the evaluation tree.
    ///
    /// This clears [`Self::decision_id`], which identifies the decision the
    /// previous tree explained.
    pub fn set_root(&mut self, result: PolicyEvalResult) {
        self.root = Some(result);
        self.decision_id = None;
    }

    /// Returns a reference to the root [`PolicyEvalResult`], if present.
    pub fn root(&self) -> Option<&PolicyEvalResult> {
        self.root.as_ref()
    }

    /// Returns the identifier of the [`crate::DecisionRecord`] written for this
    /// decision, or `None` if the checker has no [`crate::AuditSink`].
    ///
    /// Return it with an error response so a support request can be matched to
    /// its audit record.
    pub fn decision_id(&self) -> Option<&str> {
        self.decision_id.as_deref()
    }

    /// Returns a formatted, indented representation of the evaluation tree.
    ///
    /// Each node shows a `✔` or `✘` prefix, the policy name, and the reason.
    /// Combined nodes indent their children for readability.
    pub fn format(&self) -> String {
        match &self.root {
            Some(root) => root.format(0),
            None => "No evaluation trace available".to_string(),
        }
    }
}

impl PolicyEvalResult {
    /// Builds a granted leaf result with no fact provenance.
    ///
    /// Prefer this over constructing [`PolicyEvalResult::Granted`] directly; use
    /// [`Self::granted_with_facts`] when the decision was informed by facts.
    ///
    /// `policy_type` accepts `&'static str` (zero-allocation, the common
    /// case), `String`, or any [`Cow<'static, str>`] convertible value.
    pub fn granted(policy_type: impl Into<Cow<'static, str>>, reason: Option<String>) -> Self {
        Self::Granted {
            policy_type: policy_type.into(),
            reason,
            provenance: Vec::new(),
        }
    }

    /// Builds a not-applicable leaf result with no fact provenance.
    ///
    /// Prefer this over constructing [`PolicyEvalResult::NotApplicable`] directly; use
    /// [`Self::not_applicable_with_facts`] when the decision was informed by facts.
    pub fn not_applicable(
        policy_type: impl Into<Cow<'static, str>>,
        reason: impl Into<String>,
    ) -> Self {
        Self::NotApplicable {
            policy_type: policy_type.into(),
            reason: reason.into(),
            provenance: Vec::new(),
        }
    }

    /// Builds a forbidden audit leaf with no fact provenance.
    ///
    /// This is an audit representation, not a veto result accepted by the
    /// checker. Custom veto policies return [`crate::VetoResult`] through
    /// [`crate::EvalCtx::forbid`] or [`crate::VetoResult::forbid`].
    pub fn forbidden(policy_type: impl Into<Cow<'static, str>>, reason: impl Into<String>) -> Self {
        Self::Forbidden {
            policy_type: policy_type.into(),
            reason: reason.into(),
            provenance: Vec::new(),
        }
    }

    /// Builds a granted leaf result carrying the facts that informed it.
    pub fn granted_with_facts(
        policy_type: impl Into<Cow<'static, str>>,
        reason: Option<String>,
        provenance: Vec<FactProvenance>,
    ) -> Self {
        Self::Granted {
            policy_type: policy_type.into(),
            reason,
            provenance,
        }
    }

    /// Builds an abstention with explicit facts, or an indeterminate result if
    /// any of those facts failed to load. The reason and facts are preserved.
    pub fn not_applicable_with_facts(
        policy_type: impl Into<Cow<'static, str>>,
        reason: impl Into<String>,
        provenance: Vec<FactProvenance>,
    ) -> Self {
        crate::policy::attach_recorded(Self::not_applicable(policy_type, reason), provenance)
    }

    /// Builds a forbidden leaf result carrying the facts that informed it.
    pub fn forbidden_with_facts(
        policy_type: impl Into<Cow<'static, str>>,
        reason: impl Into<String>,
        provenance: Vec<FactProvenance>,
    ) -> Self {
        Self::Forbidden {
            policy_type: policy_type.into(),
            reason: reason.into(),
            provenance,
        }
    }

    /// Builds an indeterminate leaf result with no fact provenance.
    ///
    /// Use this when the policy could not be evaluated because an input it
    /// needed was unavailable and the failure is explained by `reason`
    /// alone. Prefer [`Self::indeterminate_with_facts`] (or
    /// [`crate::EvalCtx::indeterminate`] inside policy bodies) when the
    /// failed fact loads are known, so callers can classify the failure via
    /// [`FactProvenance::error_kind`].
    pub fn indeterminate(
        policy_type: impl Into<Cow<'static, str>>,
        reason: impl Into<String>,
    ) -> Self {
        Self::Indeterminate {
            policy_type: policy_type.into(),
            reason: reason.into(),
            provenance: Vec::new(),
        }
    }

    /// Builds an indeterminate leaf result carrying the facts that could not
    /// be loaded (and any that were).
    pub fn indeterminate_with_facts(
        policy_type: impl Into<Cow<'static, str>>,
        reason: impl Into<String>,
        provenance: Vec<FactProvenance>,
    ) -> Self {
        Self::Indeterminate {
            policy_type: policy_type.into(),
            reason: reason.into(),
            provenance,
        }
    }

    /// Returns the decision carried by this node.
    ///
    /// Leaves map 1:1 onto their variant; [`PolicyEvalResult::Combined`]
    /// Returns the name of this audit-tree node.
    pub fn policy_type(&self) -> &str {
        match self {
            Self::Granted { policy_type, .. }
            | Self::NotApplicable { policy_type, .. }
            | Self::Forbidden { policy_type, .. }
            | Self::Indeterminate { policy_type, .. }
            | Self::Combined { policy_type, .. } => policy_type,
        }
    }

    /// returns its stored aggregate decision without walking children.
    pub fn decision(&self) -> Decision {
        match self {
            Self::Granted { .. } => Decision::Grant,
            Self::NotApplicable { .. } => Decision::NotApplicable,
            Self::Forbidden { .. } => Decision::Forbid,
            Self::Indeterminate { .. } => Decision::Indeterminate,
            Self::Combined { decision, .. } => *decision,
        }
    }

    /// Returns whether this evaluation resulted in access being granted
    pub fn is_granted(&self) -> bool {
        self.decision() == Decision::Grant
    }

    /// Whether this node's aggregate decision is a veto.
    ///
    /// Audit descendants can contain inactive vetoes (for example one child
    /// of an all-of veto whose other child passed). Only the node's decision
    /// carries authority.
    pub fn is_forbidden(&self) -> bool {
        self.decision() == Decision::Forbid
    }

    /// Walks the nodes that carried a definite `decision`, outermost first,
    /// skipping checker roots.
    ///
    /// OR, delegation, and checker-root nodes pass a decision up from one
    /// child, so the walk continues into the first child with that decision.
    /// Any other aggregate (AND, NOT, all-of veto) reached its decision as a
    /// whole and ends the walk: naming one of its children would credit a
    /// guard with an outcome that every child was needed for. The walk is
    /// empty when this node's decision differs.
    fn decisive_nodes(&self, decision: Decision) -> impl Iterator<Item = &Self> + '_ {
        std::iter::successors(
            (self.decision() == decision).then_some(self),
            move |node| match node {
                Self::Combined {
                    operation: CombineOp::Or | CombineOp::Delegate | CombineOp::DenyOverrides,
                    children,
                    ..
                } => children.iter().find(|child| child.decision() == decision),
                _ => None,
            },
        )
        .filter(|node| {
            !matches!(
                node,
                Self::Combined {
                    operation: CombineOp::DenyOverrides,
                    ..
                }
            )
        })
    }

    /// The grant spine: see [`Self::decisive_nodes`].
    pub(crate) fn grant_nodes(&self) -> impl Iterator<Item = &Self> + '_ {
        self.decisive_nodes(Decision::Grant)
    }

    /// The veto spine: see [`Self::decisive_nodes`].
    pub(crate) fn forbid_nodes(&self) -> impl Iterator<Item = &Self> + '_ {
        self.decisive_nodes(Decision::Forbid)
    }

    /// Names the node that decided a veto, with its reason when it is a leaf.
    pub(crate) fn forbidden_leaf(&self) -> Option<(&str, Option<&str>)> {
        self.forbid_nodes()
            .last()
            .map(|node| (node.policy_type(), node.reason_str()))
    }

    /// Attributes uncertainty along the active indeterminate spine.
    ///
    /// Resolved subtrees are skipped. An aggregate's own recorded failures
    /// are attributed to that aggregate. Every indeterminate aggregate the
    /// crate produces either contains an indeterminate leaf or carries a
    /// failed fact in its own provenance, so this search always names a
    /// policy for a crate-built tree.
    pub(crate) fn indeterminate_leaf(&self) -> Option<(&str, &str)> {
        const FACT_FAILURE_REASON: &str = "A consulted fact could not be loaded";
        match self {
            Self::Indeterminate {
                policy_type,
                reason,
                ..
            } => Some((policy_type.as_ref(), reason.as_str())),
            Self::Combined {
                policy_type,
                children,
                provenance,
                decision: Decision::Indeterminate,
                ..
            } => children
                .iter()
                .find_map(Self::indeterminate_leaf)
                .or_else(|| {
                    provenance
                        .iter()
                        .any(|fact| fact.outcome == FactOutcome::Error)
                        .then(|| (policy_type.as_ref(), FACT_FAILURE_REASON))
                }),
            Self::Combined { .. }
            | Self::Granted { .. }
            | Self::NotApplicable { .. }
            | Self::Forbidden { .. } => None,
        }
    }

    /// Returns the reason string if available
    pub fn reason(&self) -> Option<String> {
        self.reason_str().map(str::to_owned)
    }

    /// Returns the reason without cloning, if available.
    ///
    /// Borrowing analogue of [`Self::reason`] for callers that only need
    /// to inspect or render the reason.
    pub fn reason_str(&self) -> Option<&str> {
        match self {
            Self::Granted { reason, .. } => reason.as_deref(),
            Self::NotApplicable { reason, .. }
            | Self::Forbidden { reason, .. }
            | Self::Indeterminate { reason, .. } => Some(reason),
            Self::Combined { .. } => None,
        }
    }

    /// Returns the facts the policy consulted to reach this decision.
    ///
    /// Aggregate nodes contain their own facts; child facts remain on their children.
    pub fn provenance(&self) -> &[FactProvenance] {
        match self {
            Self::Granted { provenance, .. }
            | Self::NotApplicable { provenance, .. }
            | Self::Forbidden { provenance, .. }
            | Self::Indeterminate { provenance, .. }
            | Self::Combined { provenance, .. } => provenance,
        }
    }

    /// Formats the evaluation tree with indentation for readability.
    ///
    /// Control characters in names, reasons and facts are escaped, so each
    /// node and fact stays on its own line.
    pub fn format(&self, indent: usize) -> String {
        let indent_str = " ".repeat(indent);

        match self {
            Self::Granted {
                policy_type,
                reason,
                provenance,
            } => {
                let reason_text = reason
                    .as_ref()
                    .map_or("".to_string(), |r| format!(": {}", SingleLine(r)));
                let headline = format!(
                    "{}✔ {} GRANTED{}",
                    indent_str,
                    SingleLine(policy_type),
                    reason_text
                );
                Self::append_provenance(headline, &indent_str, provenance)
            }
            Self::NotApplicable {
                policy_type,
                reason,
                provenance,
            } => {
                let headline = format!(
                    "{}✘ {} NOT_APPLICABLE: {}",
                    indent_str,
                    SingleLine(policy_type),
                    SingleLine(reason)
                );
                Self::append_provenance(headline, &indent_str, provenance)
            }
            Self::Forbidden {
                policy_type,
                reason,
                provenance,
            } => {
                let headline = format!(
                    "{}⛔ {} FORBIDDEN: {}",
                    indent_str,
                    SingleLine(policy_type),
                    SingleLine(reason)
                );
                Self::append_provenance(headline, &indent_str, provenance)
            }
            Self::Indeterminate {
                policy_type,
                reason,
                provenance,
            } => {
                let headline = format!(
                    "{}⚠ {} INDETERMINATE: {}",
                    indent_str,
                    SingleLine(policy_type),
                    SingleLine(reason)
                );
                Self::append_provenance(headline, &indent_str, provenance)
            }
            Self::Combined {
                policy_type,
                operation,
                children,
                decision,
                provenance,
            } => {
                let decision_char = match decision {
                    Decision::Grant => "✔",
                    Decision::NotApplicable => "✘",
                    Decision::Forbid => "⛔",
                    Decision::Indeterminate => "⚠",
                };
                let mut result = format!(
                    "{}{} {} ({})",
                    indent_str,
                    decision_char,
                    SingleLine(policy_type),
                    operation
                );

                result = Self::append_provenance(result, &indent_str, provenance);
                for child in children {
                    result.push_str(&format!("\n{}", child.format(indent + 2)));
                }
                result
            }
        }
    }

    /// Appends one indented `↳ fact …` line per consulted fact under a leaf node.
    fn append_provenance(
        headline: String,
        indent_str: &str,
        provenance: &[FactProvenance],
    ) -> String {
        let mut result = headline;
        for fact in provenance {
            result.push_str(&format!("\n{indent_str}  ↳ {fact}"));
        }
        result
    }
}

impl fmt::Display for PolicyEvalResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tree = self.format(0);
        write!(f, "{}", tree)
    }
}
