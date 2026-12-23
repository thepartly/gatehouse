//! Contract for the default `evaluate_batch`. Items run one after another
//! unless the policy opts in with `combines_fact_loads`. A policy that does gets
//! one source call per round and key type, decides every item as a single check
//! would, and keeps the I/O it does before its first fact sequential.

use async_trait::async_trait;
use gatehouse::{
    AccessEvaluation, EvalCtx, EvaluationSession, FactKey, FactLoadError, FactLoadResult,
    FactRegistry, FactSource, GrantResult, PermissionChecker, Policy, PolicyBuilder, PolicyDomain,
    VetoPolicy, VetoResult,
};
use proptest::prelude::*;
use std::borrow::Cow;
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

struct Items;

impl PolicyDomain for Items {
    type Subject = ();
    type Action = ();
    type Resource = Item;
    type Context = ();
}

#[derive(Clone, Debug)]
struct Item {
    id: u32,
    steps: Vec<Step>,
}

/// What a scripted policy does with one item, in order.
#[derive(Clone, Copy, Debug)]
enum Step {
    Fact(u32),
    Facts(u32, u32),
    Other(u32),
    Yield,
    Sleep,
    FactWhileSleeping(u32),
    BothTypes(u32, u32),
    FactWithTimeout(u32),
    AbandonedFact(u32),
    CancelledFact(u32),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Even(u32);

impl FactKey for Even {
    type Value = bool;
    const NAME: &'static str = "even";
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Small(u32);

impl FactKey for Small {
    type Value = bool;
    const NAME: &'static str = "small";
}

const BROKEN: u32 = 13;

#[derive(Clone, Default)]
struct Backend {
    even_calls: Arc<Mutex<Vec<Vec<u32>>>>,
    small_calls: Arc<Mutex<Vec<Vec<u32>>>>,
    max_batch_size: Option<NonZeroUsize>,
}

impl Backend {
    fn session(&self) -> EvaluationSession {
        FactRegistry::builder()
            .with::<Even, _>(self.clone())
            .with::<Small, _>(self.clone())
            .build()
            .session()
    }
    fn even_calls(&self) -> Vec<Vec<u32>> {
        self.even_calls.lock().unwrap().clone()
    }
    fn small_calls(&self) -> Vec<Vec<u32>> {
        self.small_calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl FactSource<Even> for Backend {
    async fn load_many(&self, keys: &[Even]) -> Vec<FactLoadResult<bool>> {
        let ids = keys.iter().map(|key| key.0).collect();
        self.even_calls.lock().unwrap().push(ids);
        tokio::time::sleep(Duration::from_millis(1)).await;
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

#[async_trait]
impl FactSource<Small> for Backend {
    async fn load_many(&self, keys: &[Small]) -> Vec<FactLoadResult<bool>> {
        let ids = keys.iter().map(|key| key.0).collect();
        self.small_calls.lock().unwrap().push(ids);
        keys.iter()
            .map(|key| FactLoadResult::Found(key.0 < 10))
            .collect()
    }
}

/// Grants when every fact in the item's script is true. Combines fact loads.
#[derive(Clone, Default)]
struct Scripted {
    in_io: Arc<AtomicUsize>,
    peak_io: Arc<AtomicUsize>,
}

impl Scripted {
    async fn io<T>(&self, work: impl Future<Output = T>) -> T {
        let running = self.in_io.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_io.fetch_max(running, Ordering::SeqCst);
        let result = work.await;
        self.in_io.fetch_sub(1, Ordering::SeqCst);
        result
    }

    async fn holds(&self, ctx: &EvalCtx<'_, Items>) -> bool {
        let found = |fact| matches!(fact, FactLoadResult::Found(true));
        let nap = || tokio::time::sleep(Duration::from_millis(1));
        for step in &ctx.resource.steps {
            let holds = match *step {
                Step::Fact(id) => found(ctx.fact(Even(id)).await),
                Step::Facts(a, b) => ctx.facts(&[Even(a), Even(b)]).await.into_iter().all(found),
                Step::Other(id) => found(ctx.fact(Small(id)).await),
                Step::Yield => {
                    self.io(tokio::task::yield_now()).await;
                    true
                }
                Step::Sleep => {
                    self.io(nap()).await;
                    true
                }
                Step::FactWhileSleeping(id) => found(tokio::join!(ctx.fact(Even(id)), nap()).0),
                Step::BothTypes(a, b) => {
                    let (a, b) = tokio::join!(biased; ctx.fact(Even(a)), ctx.fact(Small(b)));
                    found(a) && found(b)
                }
                Step::FactWithTimeout(id) => {
                    let load = ctx.fact(Even(id));
                    tokio::time::timeout(Duration::from_secs(1), load)
                        .await
                        .is_ok_and(found)
                }
                Step::CancelledFact(id) => {
                    tokio::select! {
                        biased;
                        _ = ctx.fact(Even(id)) => false,
                        _ = tokio::task::yield_now() => true,
                    }
                }
                Step::AbandonedFact(id) => {
                    tokio::select! {
                        biased;
                        _ = ctx.fact(Small(id)) => {}
                        _ = tokio::task::yield_now() => {}
                    }
                    true
                }
            };
            if !holds {
                return false;
            }
        }
        true
    }
}

#[async_trait]
impl Policy<Items> for Scripted {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Items>) -> GrantResult {
        if self.holds(ctx).await {
            ctx.grant(format!("item {}", ctx.resource.id))
        } else {
            ctx.not_applicable(format!("item {}", ctx.resource.id))
        }
    }
    fn combines_fact_loads(&self) -> bool {
        true
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "Scripted".into()
    }
}

#[async_trait]
impl VetoPolicy<Items> for Scripted {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Items>) -> VetoResult {
        if self.holds(ctx).await {
            ctx.forbid(format!("item {}", ctx.resource.id))
        } else {
            ctx.pass(format!("item {}", ctx.resource.id))
        }
    }
    fn combines_fact_loads(&self) -> bool {
        true
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "Scripted".into()
    }
}

fn granting(policy: impl Policy<Items> + 'static) -> PermissionChecker<Items> {
    let mut checker = PermissionChecker::new();
    checker.add_policy(policy);
    checker
}

fn items(count: u32, steps: impl Fn(u32) -> Vec<Step>) -> Vec<Item> {
    (0..count)
        .map(|id| Item {
            id,
            steps: steps(id),
        })
        .collect()
}

/// Evaluates a batch, failing instead of hanging if it stops making progress.
/// Tests run on paused time, so a stalled batch fails at once.
async fn evaluate(
    checker: &PermissionChecker<Items>,
    session: &EvaluationSession,
    items: &[Item],
) -> Vec<AccessEvaluation> {
    let bound = checker.bind(session, &(), &(), &());
    let evaluations = tokio::time::timeout(Duration::from_secs(10), bound.evaluate(items))
        .await
        .expect("the batch must make progress");
    evaluations.into_iter().map(|(_, result)| result).collect()
}

fn describe(evaluations: &[AccessEvaluation]) -> Vec<String> {
    evaluations
        .iter()
        .map(|evaluation| format!("{evaluation:?}"))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn one_fact_per_item_costs_one_source_call() {
    let backend = Backend::default();
    let items = items(100, |id| vec![Step::Fact(id)]);
    let evaluations = evaluate(&granting(Scripted::default()), &backend.session(), &items).await;

    assert_eq!(backend.even_calls(), [(0..100).collect::<Vec<_>>()]);
    for (item, evaluation) in items.iter().zip(&evaluations) {
        if item.id == BROKEN {
            evaluation.assert_indeterminate();
        } else {
            assert_eq!(evaluation.is_granted(), item.id % 2 == 0, "{}", item.id);
        }
        let trace = format!("{evaluation:?}");
        assert!(trace.contains(&format!("\"Even({})\"", item.id)), "{trace}");
    }
}

#[tokio::test(start_paused = true)]
async fn vetoes_combine_their_loads_too() {
    let backend = Backend::default();
    let mut checker = granting(PolicyBuilder::<Items>::new("Everyone").allow_all());
    checker.add_veto(Scripted::default());
    let items = items(10, |id| vec![Step::Fact(id)]);
    let evaluations = evaluate(&checker, &backend.session(), &items).await;

    assert_eq!(backend.even_calls().len(), 1);
    for (item, evaluation) in items.iter().zip(&evaluations) {
        assert_eq!(evaluation.is_granted(), item.id % 2 == 1, "{}", item.id);
    }
}

#[tokio::test(start_paused = true)]
async fn each_dependent_load_costs_one_call_per_key_type() {
    let backend = Backend::default();
    // Odd items stop after the first fact and must not reach the second round.
    let items = items(6, |id| {
        vec![
            Step::Fact(id),
            Step::Facts(id + 100, id + 200),
            Step::Other(id),
        ]
    });
    evaluate(&granting(Scripted::default()), &backend.session(), &items).await;

    assert_eq!(
        backend.even_calls(),
        [vec![0, 1, 2, 3, 4, 5], vec![100, 200, 102, 202, 104, 204]]
    );
    assert_eq!(backend.small_calls(), [vec![0, 2, 4]]);
}

#[tokio::test(start_paused = true)]
async fn one_round_loads_every_requested_key_type() {
    let backend = Backend::default();
    let items = items(6, |id| match id % 2 {
        0 => vec![Step::Fact(id)],
        _ => vec![Step::Other(id)],
    });
    let evaluations = evaluate(&granting(Scripted::default()), &backend.session(), &items).await;

    assert!(evaluations.iter().all(AccessEvaluation::is_granted));
    assert_eq!(backend.even_calls(), [vec![0, 2, 4]]);
    assert_eq!(backend.small_calls(), [vec![1, 3, 5]]);
}

#[tokio::test(start_paused = true)]
async fn cached_facts_are_not_loaded_again() {
    let backend = Backend::default();
    let session = backend.session();
    let checker = granting(Scripted::default());
    let mut batch = items(4, |id| vec![Step::Fact(id)]);
    evaluate(&checker, &session, &batch[..2]).await;
    evaluate(&checker, &session, &batch).await;
    assert_eq!(backend.even_calls(), [vec![0, 1], vec![2, 3]]);

    // A partly cached request still waits for the key that is missing.
    batch.truncate(2);
    batch[0].steps = vec![Step::Facts(0, 50)];
    batch[1].steps = vec![Step::Facts(60, 2)];
    evaluate(&checker, &session, &batch).await;
    assert_eq!(backend.even_calls()[2..], [vec![50, 60]]);

    // A cached first fact does not cost its item a round.
    batch[0].steps = vec![Step::Fact(0), Step::Fact(70)];
    batch[1].steps = vec![Step::Fact(72)];
    evaluate(&checker, &session, &batch).await;
    assert_eq!(backend.even_calls()[3..], [vec![70, 72]]);
}

#[tokio::test(start_paused = true)]
async fn batch_size_limits_still_apply() {
    let two = NonZeroUsize::new(2);
    let items = items(4, |id| vec![Step::Fact(id)]);

    let backend = Backend {
        max_batch_size: two,
        ..Backend::default()
    };
    let checker = granting(Scripted::default());
    evaluate(&checker, &backend.session(), &items).await;
    assert_eq!(backend.even_calls(), [vec![0, 1], vec![2, 3]]);

    let backend = Backend::default();
    let checker = checker.with_max_batch_size(two.unwrap());
    evaluate(&checker, &backend.session(), &items).await;
    assert_eq!(backend.even_calls(), [vec![0, 1], vec![2, 3]]);
}

#[tokio::test(start_paused = true)]
async fn a_policy_that_does_its_own_io_first_is_not_fanned_out() {
    for wait in [Step::Sleep, Step::Yield] {
        let policy = Scripted::default();
        let backend = Backend::default();
        let items = items(8, |id| vec![wait, Step::Fact(id * 2)]);
        let evaluations = evaluate(&granting(policy.clone()), &backend.session(), &items).await;

        assert!(evaluations.iter().all(AccessEvaluation::is_granted));
        assert_eq!(policy.peak_io.load(Ordering::SeqCst), 1, "{wait:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn io_after_a_fact_holds_back_items_that_have_not_started() {
    // Items 0 and 1 do I/O after their fact was loaded or given up, while
    // item 2 has not started because item 1 did I/O first.
    for fact in [Step::Other, Step::CancelledFact] {
        let policy = Scripted::default();
        let batch = [
            vec![fact(0), Step::Sleep, Step::Sleep, Step::Sleep],
            vec![Step::Sleep, fact(1), Step::Sleep, Step::Sleep],
            vec![Step::Sleep],
        ];
        let batch = items(3, |id| batch[id as usize].clone());
        let checker = granting(policy.clone());
        evaluate(&checker, &Backend::default().session(), &batch).await;
        assert_eq!(policy.peak_io.load(Ordering::SeqCst), 2, "{batch:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_unregistered_source_is_indeterminate_for_every_item() {
    let items = items(3, |id| vec![Step::Fact(id)]);
    let checker = granting(Scripted::default());
    for session in [
        EvaluationSession::empty(),
        EvaluationSession::shared_empty().clone(),
    ] {
        for evaluation in evaluate(&checker, &session, &items).await {
            evaluation.assert_indeterminate();
        }
    }
}

/// Holds an async lock across a fact load, so only one item can be suspended
/// in the load at a time.
struct LockAcrossFact(tokio::sync::Mutex<()>);

#[async_trait]
impl Policy<Items> for LockAcrossFact {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Items>) -> GrantResult {
        let _guard = self.0.lock().await;
        match ctx.fact(Small(ctx.resource.id)).await {
            FactLoadResult::Found(true) => ctx.grant("small"),
            _ => ctx.not_applicable("not small"),
        }
    }
    fn combines_fact_loads(&self) -> bool {
        true
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "LockAcrossFact".into()
    }
}

#[tokio::test(start_paused = true)]
async fn a_lock_held_across_a_load_does_not_stall_the_batch() {
    let backend = Backend::default();
    let checker = granting(LockAcrossFact(tokio::sync::Mutex::new(())));
    let evaluations = evaluate(&checker, &backend.session(), &items(5, |_| vec![])).await;
    assert!(evaluations.iter().all(AccessEvaluation::is_granted));
}

/// Counts how often the batch polls an item that only waits on a fact.
struct CountsPolls(Arc<AtomicUsize>);

#[async_trait]
impl Policy<Items> for CountsPolls {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Items>) -> GrantResult {
        let mut fact = std::pin::pin!(ctx.fact(Even(ctx.resource.id)));
        std::future::poll_fn(|cx| {
            self.0.fetch_add(1, Ordering::SeqCst);
            fact.as_mut().poll(cx)
        })
        .await;
        ctx.grant("counted")
    }
    fn combines_fact_loads(&self) -> bool {
        true
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "CountsPolls".into()
    }
}

#[tokio::test(start_paused = true)]
async fn items_waiting_on_a_load_are_not_polled_while_it_runs() {
    let polls = Arc::new(AtomicUsize::new(0));
    // Ten source calls, so the batch is woken many times during the load.
    let backend = Backend {
        max_batch_size: NonZeroUsize::new(1),
        ..Backend::default()
    };
    let checker = granting(CountsPolls(polls.clone()));
    evaluate(&checker, &backend.session(), &items(10, |_| vec![])).await;

    assert_eq!(backend.even_calls().len(), 10);
    assert_eq!(
        polls.load(Ordering::SeqCst),
        20,
        "once to ask, once to read"
    );
}

/// Runs a closure per item, for policies that do unusual things with a fact.
struct Custom<F> {
    combine: bool,
    evaluate: F,
}

type Evaluation<'a> = Pin<Box<dyn Future<Output = GrantResult> + Send + 'a>>;

fn custom<F>(combine: bool, evaluate: F) -> Custom<F>
where
    F: for<'a> Fn(&'a EvalCtx<'_, Items>) -> Evaluation<'a> + Send + Sync,
{
    Custom { combine, evaluate }
}

#[async_trait]
impl<F> Policy<Items> for Custom<F>
where
    F: for<'a> Fn(&'a EvalCtx<'_, Items>) -> Evaluation<'a> + Send + Sync,
{
    async fn evaluate(&self, ctx: &EvalCtx<'_, Items>) -> GrantResult {
        (self.evaluate)(ctx).await
    }
    fn combines_fact_loads(&self) -> bool {
        self.combine
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "Custom".into()
    }
}

fn decide(ctx: &EvalCtx<'_, Items>, fact: FactLoadResult<bool>) -> GrantResult {
    match fact {
        FactLoadResult::Found(true) => ctx.grant("found"),
        FactLoadResult::Error(error) => ctx.indeterminate(error.to_string()),
        _ => ctx.not_applicable("not found"),
    }
}

/// Answers `true` after a delay, recording calls and cancellations.
#[derive(Clone)]
struct Slow {
    delay: Duration,
    calls: Arc<AtomicUsize>,
    cancelled: Arc<AtomicUsize>,
}

impl Slow {
    fn new(delay: Duration) -> Self {
        Self {
            delay,
            calls: Arc::default(),
            cancelled: Arc::default(),
        }
    }
    fn session(&self) -> EvaluationSession {
        let builder = FactRegistry::builder();
        builder.with::<Even, _>(self.clone()).build().session()
    }
}

struct CountDrop(Arc<AtomicUsize>);

impl Drop for CountDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl FactSource<Even> for Slow {
    async fn load_many(&self, keys: &[Even]) -> Vec<FactLoadResult<bool>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let cancelled = CountDrop(self.cancelled.clone());
        tokio::time::sleep(self.delay).await;
        std::mem::forget(cancelled);
        vec![FactLoadResult::Found(true); keys.len()]
    }
}

const MS: Duration = Duration::from_millis(1);

#[tokio::test(start_paused = true)]
async fn items_run_one_after_another_unless_the_policy_opts_in() {
    let boxed = |combine| -> Box<dyn Policy<Items>> {
        Box::new(custom(combine, |ctx| {
            Box::pin(async move { decide(ctx, ctx.fact(Even(ctx.resource.id * 2)).await) })
        }))
    };
    let shared = |combine| -> Arc<dyn Policy<Items>> { Arc::from(boxed(combine)) };
    let batch = items(2, |_| vec![]);
    for (combine, calls) in [(false, vec![vec![0], vec![2]]), (true, vec![vec![0, 2]])] {
        assert_eq!(boxed(combine).combines_fact_loads(), combine);
        assert_eq!(shared(combine).combines_fact_loads(), combine);
        for checker in [granting(boxed(combine)), granting(shared(combine))] {
            let backend = Backend::default();
            let evaluations = evaluate(&checker, &backend.session(), &batch).await;
            assert!(evaluations.iter().all(AccessEvaluation::is_granted));
            assert_eq!(backend.even_calls(), calls);
        }
    }
}

/// Implements only what `VetoPolicy` requires.
struct PlainVeto;

#[async_trait]
impl VetoPolicy<Items> for PlainVeto {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Items>) -> VetoResult {
        ctx.fact(Even(ctx.resource.id)).await;
        ctx.pass("allowed")
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "PlainVeto".into()
    }
}

#[tokio::test(start_paused = true)]
async fn vetoes_run_one_after_another_unless_they_opt_in() {
    let backend = Backend::default();
    let mut checker = PermissionChecker::new();
    checker.add_veto(PlainVeto);
    evaluate(&checker, &backend.session(), &items(2, |_| vec![])).await;
    assert_eq!(backend.even_calls(), [[0], [1]]);

    let vetoes: [(Box<dyn VetoPolicy<Items>>, bool); 2] = [
        (Box::new(PlainVeto), false),
        (Box::new(Scripted::default()), true),
    ];
    for (veto, combine) in vetoes {
        assert_eq!(veto.combines_fact_loads(), combine);
        assert_eq!(
            Arc::<dyn VetoPolicy<Items>>::from(veto).combines_fact_loads(),
            combine
        );
    }
}

#[tokio::test(start_paused = true)]
async fn repeated_keys_reach_the_source_once() {
    let backend = Backend::default();
    let batch = items(100, |_| vec![Step::Fact(4)]);
    evaluate(&granting(Scripted::default()), &backend.session(), &batch).await;
    assert_eq!(backend.even_calls(), [[4]]);
}

#[tokio::test(start_paused = true)]
async fn facts_behind_a_timeout_are_combined_too() {
    let backend = Backend::default();
    let batch = items(4, |id| vec![Step::FactWithTimeout(id * 2)]);
    evaluate(&granting(Scripted::default()), &backend.session(), &batch).await;
    assert_eq!(backend.even_calls(), [[0, 2, 4, 6]]);
}

/// Gives up on a fact after 1 ms, then asks for it once more.
fn impatient() -> PermissionChecker<Items> {
    granting(custom(true, |ctx| {
        Box::pin(async move {
            let key = Even(ctx.resource.id);
            let first = tokio::time::timeout(MS, ctx.fact(key.clone())).await;
            match first {
                Ok(fact) => decide(ctx, fact),
                Err(_) => decide(ctx, ctx.fact(key).await),
            }
        })
    }))
}

#[tokio::test(start_paused = true)]
async fn a_timeout_cancels_the_load_as_it_does_in_a_single_check() {
    for count in 1..4 {
        let source = Slow::new(10 * MS);
        let batch = items(count, |_| vec![]);
        let session = source.session();
        let start = tokio::time::Instant::now();
        for evaluation in evaluate(&impatient(), &session, &batch).await {
            evaluation.assert_indeterminate();
        }
        assert_eq!(start.elapsed().as_millis(), 1, "{count} items");
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
        assert_eq!(source.cancelled.load(Ordering::SeqCst), 1);

        let session = source.session();
        let single = impatient();
        let single = single.bind(&session, &(), &(), &()).check(&batch[0]).await;
        single.assert_indeterminate();
    }
}

#[tokio::test(start_paused = true)]
async fn a_load_survives_while_another_item_still_wants_it() {
    let source = Slow::new(10 * MS);
    let checker = granting(custom(true, |ctx| {
        Box::pin(async move {
            // Item 0 gives up. The others wait.
            let patience = if ctx.resource.id == 0 { MS } else { 100 * MS };
            match tokio::time::timeout(patience, ctx.fact(Even(7))).await {
                Ok(fact) => decide(ctx, fact),
                Err(_) => ctx.indeterminate("gave up"),
            }
        })
    }));
    let evaluations = evaluate(&checker, &source.session(), &items(3, |_| vec![])).await;
    evaluations[0].assert_indeterminate();
    assert!(evaluations[1].is_granted() && evaluations[2].is_granted());
    assert_eq!(source.calls.load(Ordering::SeqCst), 1);
    assert_eq!(source.cancelled.load(Ordering::SeqCst), 0);
}

/// Polls a future with its own waker and only after that waker was used, as
/// `FuturesUnordered` does.
struct OnlyWhenWoken<F> {
    future: Pin<Box<F>>,
    flag: Arc<Flag>,
}

struct Flag {
    woken: AtomicBool,
    parent: Mutex<Option<Waker>>,
}

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, Ordering::SeqCst);
        if let Some(parent) = self.parent.lock().unwrap().take() {
            parent.wake();
        }
    }
}

impl<F: Future> Future for OnlyWhenWoken<F> {
    type Output = F::Output;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        *self.flag.parent.lock().unwrap() = Some(cx.waker().clone());
        if !self.flag.woken.swap(false, Ordering::SeqCst) {
            return Poll::Pending;
        }
        let waker = Waker::from(self.flag.clone());
        self.future.as_mut().poll(&mut Context::from_waker(&waker))
    }
}

#[tokio::test(start_paused = true)]
async fn a_nested_future_is_woken_when_its_fact_is_loaded() {
    let backend = Backend::default();
    let checker = granting(custom(true, |ctx| {
        Box::pin(async move {
            let nested = OnlyWhenWoken {
                future: Box::pin(ctx.fact(Even(ctx.resource.id * 2))),
                flag: Arc::new(Flag {
                    woken: AtomicBool::new(true),
                    parent: Mutex::new(None),
                }),
            };
            decide(ctx, nested.await)
        })
    }));
    let evaluations = evaluate(&checker, &backend.session(), &items(3, |_| vec![])).await;
    assert!(evaluations.iter().all(AccessEvaluation::is_granted));
    assert_eq!(backend.even_calls(), [[0, 2, 4]]);
}

#[tokio::test(start_paused = true)]
async fn a_missing_source_wins_a_race_as_it_does_in_a_single_check() {
    let checker = granting(custom(true, |ctx| {
        Box::pin(async move {
            tokio::select! {
                biased;
                fact = ctx.fact(Even(ctx.resource.id)) => decide(ctx, fact),
                () = std::future::ready(()) => ctx.grant("fallback"),
            }
        })
    }));
    let session = EvaluationSession::empty();
    for _cold_then_warm in 0..2 {
        for evaluation in evaluate(&checker, &session, &items(3, |_| vec![])).await {
            evaluation.assert_indeterminate();
        }
    }
}

/// Prefers a fact that is ready at once over a fallback.
struct Races;

impl Races {
    async fn fact_won(ctx: &EvalCtx<'_, Items>) -> bool {
        tokio::select! {
            biased;
            _ = ctx.fact(Small(ctx.resource.id)) => true,
            () = std::future::ready(()) => false,
        }
    }
}

#[async_trait]
impl Policy<Items> for Races {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Items>) -> GrantResult {
        ctx.grant(format!("fact won: {}", Self::fact_won(ctx).await))
    }
    fn combines_fact_loads(&self) -> bool {
        true
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "Races".into()
    }
}

#[async_trait]
impl VetoPolicy<Items> for Races {
    async fn evaluate(&self, ctx: &EvalCtx<'_, Items>) -> VetoResult {
        ctx.forbid(format!("fact won: {}", Self::fact_won(ctx).await))
    }
    fn combines_fact_loads(&self) -> bool {
        true
    }
    fn policy_type(&self) -> Cow<'static, str> {
        "Races".into()
    }
}

#[tokio::test(start_paused = true)]
async fn a_batch_of_one_is_evaluated_directly() {
    let mut vetoing = PermissionChecker::new();
    vetoing.add_veto(Races);
    for checker in [granting(Races), vetoing] {
        let session = Backend::default().session();
        let evaluations = evaluate(&checker, &session, &items(1, |_| vec![])).await;
        let trace = format!("{:?}", evaluations[0]);
        assert!(trace.contains("fact won: true"), "{trace}");
    }
}

fn step() -> impl Strategy<Value = Step> {
    let id = 0..16u32;
    prop_oneof![
        4 => id.clone().prop_map(Step::Fact),
        2 => (id.clone(), id.clone()).prop_map(|(a, b)| Step::Facts(a, b)),
        2 => id.clone().prop_map(Step::Other),
        1 => Just(Step::Yield),
        1 => Just(Step::Sleep),
        1 => id.clone().prop_map(Step::FactWhileSleeping),
        1 => (id.clone(), id.clone()).prop_map(|(a, b)| Step::BothTypes(a, b)),
        1 => id.clone().prop_map(Step::FactWithTimeout),
        1 => id.prop_map(Step::AbandonedFact),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn a_batch_decides_each_item_as_a_single_check_would(
        scripts in prop::collection::vec(prop::collection::vec(step(), 0..5), 0..12),
        veto in any::<bool>(),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let batch = items(scripts.len() as u32, |id| scripts[id as usize].clone());
            let mut checker = PermissionChecker::new();
            if veto {
                checker.add_veto(Scripted::default());
                checker.add_policy(PolicyBuilder::<Items>::new("Everyone").allow_all());
            } else {
                checker.add_policy(Scripted::default());
            }

            let mut single = Vec::new();
            for item in &batch {
                let session = Backend::default().session();
                single.push(checker.bind(&session, &(), &(), &()).check(item).await);
            }
            let session = Backend::default().session();
            let batched = evaluate(&checker, &session, &batch).await;
            // Whether an abandoned load leaves evidence, and the order of facts
            // requested at the same time, depend on timing. Compare the
            // decision for those scripts and the full trace for the rest.
            for ((item, single), batched) in batch.iter().zip(&single).zip(&batched) {
                let timed = |step: &Step| {
                    matches!(step, Step::AbandonedFact(_) | Step::BothTypes(..))
                };
                if item.steps.iter().any(timed) {
                    prop_assert_eq!(single.is_granted(), batched.is_granted());
                } else {
                    prop_assert_eq!(
                        describe(std::slice::from_ref(single)),
                        describe(std::slice::from_ref(batched))
                    );
                }
            }
            Ok(())
        })?;
    }
}
