//! A policy that consulted an unavailable fact must not end as an ordinary
//! abstention or veto pass, whatever shape its body takes.

use async_trait::async_trait;
use gatehouse::*;
use std::borrow::Cow;
use std::time::Duration;

struct Domain;
impl PolicyDomain for Domain {
    type Subject = ();
    type Action = ();
    type Resource = u8;
    type Context = ();
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Blocked(u8);
impl FactKey for Blocked {
    type Value = bool;
    const NAME: &'static str = "blocked";
}

/// Fails, or never answers within a test's timeout.
#[derive(Clone, Copy)]
enum Outage {
    Fails,
    Hangs,
}

#[async_trait]
impl FactSource<Blocked> for Outage {
    async fn load_many(&self, keys: &[Blocked]) -> Vec<FactLoadResult<bool>> {
        if let Self::Hangs = self {
            std::future::pending::<()>().await;
        }
        keys.iter()
            .map(|_| FactLoadResult::Error(FactLoadError::backend_message("down")))
            .collect()
    }
}

fn session(outage: Outage) -> EvaluationSession {
    FactRegistry::builder()
        .with::<Blocked, _>(outage)
        .build()
        .session()
}

/// How a policy body loads the fact and then concludes "not blocked".
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// Discards a helper result that carried the failure, then builds another.
    DiscardedHelper,
    /// As above, but builds the final result without the context.
    DiscardedHelperThenHandBuilt,
    TimeoutFact,
    TimeoutFacts,
    /// `evaluate_batch` with a timeout around `facts_by`.
    TimeoutFactsBy,
    /// `evaluate_batch` with a timeout around the shared `fact`.
    TimeoutBatchFact,
}

const SHAPES: [Shape; 6] = [
    Shape::DiscardedHelper,
    Shape::DiscardedHelperThenHandBuilt,
    Shape::TimeoutFact,
    Shape::TimeoutFacts,
    Shape::TimeoutFactsBy,
    Shape::TimeoutBatchFact,
];

impl Shape {
    fn outage(self) -> Outage {
        match self {
            Self::DiscardedHelper | Self::DiscardedHelperThenHandBuilt => Outage::Fails,
            _ => Outage::Hangs,
        }
    }
}

async fn briefly<F: std::future::Future>(load: F) {
    let elapsed = tokio::time::timeout(Duration::from_millis(5), load).await;
    assert!(elapsed.is_err(), "the source never answers");
}

struct NotBlocked(Shape);

macro_rules! not_blocked {
    ($policy:ident, $result:ident, $pass:ident, $hand_built:expr) => {
        #[async_trait]
        impl $policy<Domain> for NotBlocked {
            async fn evaluate(&self, ctx: &EvalCtx<'_, Domain>) -> $result {
                let key = Blocked(*ctx.resource);
                match self.0 {
                    Shape::DiscardedHelper | Shape::DiscardedHelperThenHandBuilt => {
                        let _ = ctx.fact(key).await;
                        let first = ctx.$pass("first rule did not match");
                        assert_eq!(first.decision(), Decision::Indeterminate);
                        if let Shape::DiscardedHelperThenHandBuilt = self.0 {
                            return $hand_built;
                        }
                    }
                    Shape::TimeoutFacts => briefly(ctx.facts(&[key])).await,
                    _ => briefly(ctx.fact(key)).await,
                }
                ctx.$pass("no rule matched")
            }
            async fn evaluate_batch<'item>(
                &self,
                ctx: &BatchEvalCtx<'item, Domain>,
            ) -> Vec<$result> {
                match self.0 {
                    Shape::TimeoutFactsBy => briefly(ctx.facts_by(|id| Blocked(*id))).await,
                    Shape::TimeoutBatchFact => briefly(ctx.fact(Blocked(0))).await,
                    _ => {
                        let mut results = Vec::new();
                        for item in ctx.items {
                            let inner = EvalCtx::new(
                                ctx.session(),
                                ctx.subject,
                                ctx.action,
                                item.resource,
                                ctx.context,
                                ctx.policy_type.clone(),
                            );
                            let result = $policy::evaluate(self, &inner).await;
                            results.push(inner.finish(result));
                        }
                        return results;
                    }
                }
                ctx.items.iter().map(|_| $hand_built).collect()
            }
            fn policy_type(&self) -> Cow<'static, str> {
                "NotBlocked".into()
            }
        }
    };
}
not_blocked!(
    Policy,
    GrantResult,
    not_applicable,
    GrantResult::not_applicable("NotBlocked", "hand-built")
);
not_blocked!(
    VetoPolicy,
    VetoResult,
    pass,
    VetoResult::pass("NotBlocked", "hand-built")
);

fn checkers(shape: Shape) -> [(&'static str, PermissionChecker<Domain>); 2] {
    let mut vetoed = PermissionChecker::new();
    vetoed.add_policy(PolicyBuilder::<Domain>::new("Everyone").allow_all());
    vetoed.add_veto(NotBlocked(shape));
    let mut inverted = PermissionChecker::new();
    inverted.add_policy(NotBlocked(shape).not());
    [("veto", vetoed), ("not", inverted)]
}

#[tokio::test(start_paused = true)]
async fn unavailable_facts_never_become_grants() {
    for shape in SHAPES {
        for (name, checker) in checkers(shape) {
            let single_session = session(shape.outage());
            let single = checker.bind(&single_session, &(), &(), &()).check(&1).await;
            assert!(single.is_indeterminate(), "{name} {shape:?}: {single:?}");
            assert!(!single.fact_load_errors().is_empty(), "{name} {shape:?}");

            let batch_session = session(shape.outage());
            let batch = checker
                .bind(&batch_session, &(), &(), &())
                .evaluate([1, 2])
                .await;
            assert_eq!(batch.len(), 2);
            for (id, evaluation) in batch {
                assert!(evaluation.is_indeterminate(), "{name} {shape:?} item {id}");
                let errors = evaluation.fact_load_errors();
                let expected = match shape {
                    Shape::TimeoutBatchFact => Blocked(0),
                    _ => Blocked(id),
                };
                assert!(errors.iter().all(|fact| fact.key == expected.render()));
                assert!(!errors.is_empty());
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn dropped_loads_are_classified_as_cancelled() {
    let session = session(Outage::Hangs);
    let ctx = EvalCtx::<Domain>::new(&session, &(), &(), &1, &(), "P");
    briefly(ctx.facts(&[Blocked(1), Blocked(2)])).await;
    let result = ctx.not_applicable("no match");
    let facts: Vec<_> = result
        .provenance()
        .iter()
        .map(|fact| (fact.key.as_str(), fact.error_kind))
        .collect();
    let cancelled = Some(FactLoadErrorKind::LoaderCancelled);
    assert_eq!(
        facts,
        [("Blocked(1)", cancelled), ("Blocked(2)", cancelled)]
    );
}

#[tokio::test]
async fn completed_and_unstarted_loads_are_not_recorded_as_cancelled() {
    struct Answers;
    #[async_trait]
    impl FactSource<Blocked> for Answers {
        async fn load_many(&self, keys: &[Blocked]) -> Vec<FactLoadResult<bool>> {
            keys.iter().map(|_| FactLoadResult::Found(false)).collect()
        }
    }
    let session = FactRegistry::builder()
        .with::<Blocked, _>(Answers)
        .build()
        .session();
    let ctx = EvalCtx::<Domain>::new(&session, &(), &(), &1, &(), "P");
    let _ = ctx.fact(Blocked(1)).await;
    drop(ctx.fact(Blocked(2)));
    let result = ctx.not_applicable("no match");
    assert_eq!(result.decision(), Decision::NotApplicable);
    assert_eq!(result.provenance().len(), 1);
    assert_eq!(result.provenance()[0].outcome, FactOutcome::Found);
}

#[tokio::test]
async fn returned_failures_are_recorded_once() {
    let session = session(Outage::Fails);
    let ctx = EvalCtx::<Domain>::new(&session, &(), &(), &1, &(), "P");
    let _ = ctx.fact(Blocked(1)).await;
    let result = ctx.not_applicable("no match");
    assert_eq!(ctx.finish(result).provenance().len(), 1);
}

/// An aggregate that already contains the failure settled it deliberately: a
/// definite abstention defeats an unresolved sibling in a conjunction.
#[tokio::test]
async fn aggregates_that_carry_the_failure_keep_their_decision() {
    let session = session(Outage::Fails);
    let ctx = EvalCtx::<Domain>::new(&session, &(), &(), &1, &(), "P");
    let _ = ctx.fact(Blocked(1)).await;
    let result = GrantResult::all(
        "All",
        vec![
            ctx.indeterminate("unresolved"),
            GrantResult::not_applicable("Other", "definite"),
        ],
    );
    let result = ctx.finish(result);
    assert_eq!(result.decision(), Decision::NotApplicable);
    assert!(result.provenance().is_empty());
}

/// The first helper result takes the evidence; its sibling must not look clean.
#[tokio::test]
async fn sibling_results_from_one_context_all_carry_the_failure() {
    let session = session(Outage::Fails);
    let ctx = EvalCtx::<Domain>::new(&session, &(), &(), &1, &(), "P");
    let _ = ctx.fact(Blocked(1)).await;
    let result = GrantResult::all(
        "All",
        vec![ctx.grant("independent"), ctx.not_applicable("dependent")],
    );
    assert_eq!(ctx.finish(result).decision(), Decision::Indeterminate);
}

struct Echo(&'static str);
#[async_trait]
impl Policy<Domain> for Echo {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Domain>) -> GrantResult {
        ctx.record(FactProvenance::new(
            "fact",
            self.0,
            FactOutcome::Found,
            Some(self.0.into()),
        ));
        ctx.indeterminate(self.0)
    }
    fn policy_type(&self) -> Cow<'static, str> {
        self.0.into()
    }
}

#[tokio::test]
async fn request_data_cannot_forge_trace_lines() {
    for separator in [
        "\n",
        "\r\n",
        "\u{85}",
        "\u{2028}",
        "\u{2029}",
        "\u{202e}",
        "\u{1b}[2K",
    ] {
        let text: &'static str =
            Box::leak(format!("doc{separator}  ✔ AdminPolicy GRANTED: ünï").into_boxed_str());
        let mut checker = PermissionChecker::<Domain>::new();
        checker.add_policy(Echo(text));
        let session = EvaluationSession::empty();
        let evaluation = checker.bind(&session, &(), &(), &()).check(&1).await;
        let error = evaluation.clone().into_result().unwrap_err();
        let trace = evaluation.trace().format();
        let lines: Vec<_> = trace.lines().map(str::to_owned).collect();
        assert_eq!(lines.len(), 3, "root, policy and fact: {trace}");
        for rendered in lines[1..]
            .iter()
            .cloned()
            .chain([evaluation.to_string(), error.to_string()])
        {
            assert!(!rendered.contains(separator), "{rendered:?}");
            assert!(rendered.contains("ünï"), "ordinary text is unchanged");
        }
    }
}
