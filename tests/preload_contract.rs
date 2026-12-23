//! Contract for `preload_facts`: it saves source calls in the default
//! `evaluate_batch` and never affects a decision or its evidence.

use async_trait::async_trait;
use gatehouse::{
    AccessEvaluation, BatchEvalCtx, EvalCtx, EvaluationSession, FactKey, FactLoadError,
    FactLoadResult, FactRegistry, FactSource, GrantResult, PermissionChecker, Policy,
    PolicyBuilder, PolicyDomain, PolicyExt, VetoPolicy, VetoResult,
};
use std::borrow::Cow;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

struct Items;

impl PolicyDomain for Items {
    type Subject = ();
    type Action = ();
    type Resource = u32;
    type Context = ();
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Even(u32);

impl FactKey for Even {
    type Value = bool;
    const NAME: &'static str = "even";
}

/// Fails for this key.
const BROKEN: u32 = 3;

#[derive(Clone, Default)]
struct Source {
    calls: Arc<Mutex<Vec<Vec<u32>>>>,
    max_batch_size: Option<NonZeroUsize>,
}

impl Source {
    fn session(&self) -> EvaluationSession {
        let builder = FactRegistry::builder();
        builder.with::<Even, _>(self.clone()).build().session()
    }
    fn take_calls(&self) -> Vec<Vec<u32>> {
        std::mem::take(&mut self.calls.lock().unwrap())
    }
}

#[async_trait]
impl FactSource<Even> for Source {
    async fn load_many(&self, keys: &[Even]) -> Vec<FactLoadResult<bool>> {
        let ids = keys.iter().map(|key| key.0).collect();
        self.calls.lock().unwrap().push(ids);
        keys.iter()
            .map(|key| match key.0 {
                BROKEN => FactLoadResult::Error(FactLoadError::backend_message("down")),
                id => FactLoadResult::Found(id % 2 == 0),
            })
            .collect()
    }
    fn max_batch_size(&self) -> Option<NonZeroUsize> {
        self.max_batch_size
    }
}

/// Chooses which key to preload for an item.
type PreloadKey = fn(u32) -> u32;

/// Matches even items. Preloads the key of `preload(item)`, if set.
#[derive(Clone)]
struct IsEven {
    preload: Option<PreloadKey>,
}

const PLAIN: IsEven = IsEven { preload: None };
const PRELOADED: IsEven = IsEven {
    preload: Some(|item| item),
};

impl IsEven {
    async fn preload(&self, ctx: &BatchEvalCtx<'_, Items>) {
        if let Some(key) = self.preload {
            ctx.facts_by(|item| Even(key(*item))).await;
        }
    }
}

#[async_trait]
impl Policy<Items> for IsEven {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Items>) -> GrantResult {
        match ctx.fact(Even(*ctx.resource)).await {
            FactLoadResult::Found(true) => ctx.grant("even"),
            _ => ctx.not_applicable("not even"),
        }
    }
    async fn preload_facts<'item>(&self, ctx: &BatchEvalCtx<'item, Items>) {
        self.preload(ctx).await;
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "IsEven".into()
    }
}

#[async_trait]
impl VetoPolicy<Items> for IsEven {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Items>) -> VetoResult {
        match ctx.fact(Even(*ctx.resource)).await {
            FactLoadResult::Found(true) => ctx.forbid("even"),
            _ => ctx.pass("not even"),
        }
    }
    async fn preload_facts<'item>(&self, ctx: &BatchEvalCtx<'item, Items>) {
        self.preload(ctx).await;
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "IsEven".into()
    }
}

fn granting(policy: impl Policy<Items> + 'static) -> PermissionChecker<Items> {
    let mut checker = PermissionChecker::new();
    checker.add_policy(policy);
    checker
}

fn vetoing(policy: impl VetoPolicy<Items> + 'static) -> PermissionChecker<Items> {
    let mut checker = granting(PolicyBuilder::<Items>::new("Everyone").allow_all());
    checker.add_veto(policy);
    checker
}

async fn evaluate(checker: &PermissionChecker<Items>, source: &Source) -> Vec<AccessEvaluation> {
    let session = source.session();
    let bound = checker.bind(&session, &(), &(), &());
    let evaluations = bound.evaluate(0..6).await;
    evaluations.into_iter().map(|(_, result)| result).collect()
}

#[tokio::test]
async fn preloading_makes_one_source_call_per_batch() {
    let source = Source::default();
    let one_each: Vec<Vec<u32>> = (0..6).map(|id| vec![id]).collect();
    let together = [vec![0, 1, 2, 3, 4, 5]];

    for (checker, preloaded) in [
        (granting(PLAIN), false),
        (vetoing(PLAIN), false),
        (granting(PRELOADED), true),
        (vetoing(PRELOADED), true),
        // Wrapped policies preload too.
        (granting(PolicyExt::boxed(PRELOADED)), true),
        (granting(PRELOADED.and(PLAIN)), true),
    ] {
        evaluate(&checker, &source).await;
        let expected = if preloaded { &together[..] } else { &one_each };
        assert_eq!(source.take_calls(), expected);
    }
}

#[tokio::test]
async fn pointers_forward_preloading() {
    let source = Source::default();
    let items = [gatehouse::PolicyBatchItem { resource: &4 }];
    let grants: [Box<dyn Policy<Items>>; 2] = [
        Box::new(PRELOADED),
        Box::new(Arc::new(PRELOADED) as Arc<dyn Policy<Items>>),
    ];
    let vetoes: [Box<dyn VetoPolicy<Items>>; 2] = [
        Box::new(PRELOADED),
        Box::new(Arc::new(PRELOADED) as Arc<dyn VetoPolicy<Items>>),
    ];
    for policy in grants {
        let session = source.session();
        let ctx = BatchEvalCtx::new(&session, &(), &(), &(), &items, "test");
        Policy::preload_facts(&policy, &ctx).await;
        assert_eq!(source.take_calls(), [[4]]);
    }
    for policy in vetoes {
        let session = source.session();
        let ctx = BatchEvalCtx::new(&session, &(), &(), &(), &items, "test");
        VetoPolicy::preload_facts(&policy, &ctx).await;
        assert_eq!(source.take_calls(), [[4]]);
    }
}

#[tokio::test]
async fn batch_size_limits_split_the_preload() {
    let source = Source {
        max_batch_size: NonZeroUsize::new(4),
        ..Source::default()
    };
    evaluate(&granting(PRELOADED), &source).await;
    assert_eq!(source.take_calls(), [vec![0, 1, 2, 3], vec![4, 5]]);

    let source = Source::default();
    let checker = granting(PRELOADED).with_max_batch_size(NonZeroUsize::new(4).unwrap());
    evaluate(&checker, &source).await;
    assert_eq!(source.take_calls(), [vec![0, 1, 2, 3], vec![4, 5]]);
}

#[tokio::test]
async fn preloading_never_changes_a_decision_or_its_evidence() {
    let source = Source::default();
    // Right keys, keys no item asks for, and one failing key for every item.
    let preloads: [Option<PreloadKey>; 4] = [
        None,
        Some(|item| item),
        Some(|item| item + 100),
        Some(|_| BROKEN),
    ];
    for preload in preloads {
        let policy = IsEven { preload };
        for checker in [
            granting(policy.clone()),
            granting(PolicyExt::not(policy.clone())),
            vetoing(policy),
        ] {
            let batch = evaluate(&checker, &source).await;
            assert_eq!(batch.len(), 6);
            for (item, evaluation) in (0..6).zip(&batch) {
                let session = source.session();
                let bound = checker.bind(&session, &(), &(), &());
                let single = bound.check(&item).await;
                assert_eq!(format!("{evaluation:?}"), format!("{single:?}"));
            }
            batch[BROKEN as usize].assert_indeterminate();
        }
    }
}

#[tokio::test]
async fn a_single_check_does_not_preload() {
    let source = Source::default();
    let session = source.session();
    let checker = granting(IsEven {
        preload: Some(|item| item + 100),
    });
    let evaluation = checker.bind(&session, &(), &(), &()).check(&2).await;
    assert!(evaluation.is_granted());
    assert_eq!(source.take_calls(), [[2]]);
}
