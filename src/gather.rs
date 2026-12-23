//! Drives the items of a default `evaluate_batch` and combines their fact loads.
//!
//! Each item is an independent future. An item that asks for an uncached fact
//! adds its keys to the current round and suspends. Once no further item can
//! start, the round's keys are loaded through the session, which deduplicates
//! and caches them, and the suspended items resume and read the cache.
//!
//! No executor is involved: the caller's task polls everything, so this works
//! on any async runtime.

use crate::{EvaluationSession, FactKey};
use std::any::{Any, TypeId};
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::atomic::{fence, AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Keys of one type requested during a round.
trait KeyBatch: Any + Send {
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn load(self: Box<Self>, session: &EvaluationSession) -> BoxFuture<'_, ()>;
}

impl<K: FactKey> KeyBatch for Vec<K> {
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn load(self: Box<Self>, session: &EvaluationSession) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            session.get_many(&self).await;
        })
    }
}

#[derive(Default)]
struct Rounds {
    /// Requested keys by type, in first-request order.
    requested: Vec<(TypeId, Box<dyn KeyBatch>)>,
    /// The round new requests join.
    current: u64,
    /// Every round before this one has been loaded.
    loaded: u64,
}

pub(crate) struct Gather {
    rounds: Mutex<Rounds>,
}

impl Gather {
    pub(crate) fn new() -> Self {
        Self {
            rounds: Mutex::new(Rounds::default()),
        }
    }

    fn rounds(&self) -> std::sync::MutexGuard<'_, Rounds> {
        self.rounds.lock().expect("fact rounds poisoned")
    }

    /// Adds `keys` to the current round and waits until it has been loaded.
    ///
    /// The returned future never registers a waker: [`Self::drive`] polls
    /// suspended items itself when a round completes.
    pub(crate) async fn request<K: FactKey>(&self, keys: &[K]) {
        // Cloned before locking, because `Clone` is caller code.
        let keys = keys.to_vec();
        let round = {
            let mut rounds = self.rounds();
            let type_id = TypeId::of::<K>();
            let batch = rounds.requested.iter_mut().find(|(id, _)| *id == type_id);
            match batch {
                Some((_, batch)) => batch
                    .as_any_mut()
                    .downcast_mut::<Vec<K>>()
                    .expect("key batch type should match its id")
                    .extend(keys),
                None => rounds.requested.push((type_id, Box::new(keys))),
            }
            rounds.current
        };
        poll_fn(|_| {
            if self.rounds().loaded > round {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    /// Closes the current round, returning a future that loads its keys.
    fn close_round<'s>(&self, session: &'s EvaluationSession) -> Option<BoxFuture<'s, ()>> {
        let requested = {
            let mut rounds = self.rounds();
            if rounds.requested.is_empty() {
                return None;
            }
            rounds.current += 1;
            std::mem::take(&mut rounds.requested)
        };
        Some(Box::pin(async move {
            for (_, batch) in requested {
                batch.load(session).await;
            }
        }))
    }

    /// Marks the closed round as loaded. Requests made while it was loading
    /// belong to the current round, which is still open.
    fn finish_round(&self) {
        let mut rounds = self.rounds();
        rounds.loaded = rounds.current;
    }

    /// Runs every item to completion and returns the results in item order.
    pub(crate) async fn drive<'f, R>(
        &self,
        session: &EvaluationSession,
        unstarted: impl Iterator<Item = BoxFuture<'f, R>>,
    ) -> Vec<R> {
        let mut items = Items::with_capacity(unstarted.size_hint().0);
        let mut unstarted = unstarted.fuse();
        let mut load: Option<BoxFuture<'_, ()>> = None;

        poll_fn(|cx| {
            items.signals.set_parent(cx.waker());
            items.poll_suspended(ItemSignal::take_woken);

            loop {
                // An item waiting on anything but a fact holds back new items,
                // so policies that do their own I/O are not fanned out.
                while items.waiting_elsewhere == 0 {
                    let Some(future) = unstarted.next() else {
                        break;
                    };
                    items.start(future);
                }

                if load.is_none() {
                    load = self.close_round(session);
                }
                let Some(loading) = load.as_mut() else {
                    return if items.suspended.is_empty() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    };
                };
                if loading.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                load = None;
                self.finish_round();
                items.poll_suspended(|_| true);
            }
        })
        .await;

        items
            .results
            .into_iter()
            .map(|result| result.expect("every item completed"))
            .collect()
    }
}

struct Suspended<'f, R> {
    index: usize,
    future: BoxFuture<'f, R>,
    /// The signal this item may still wake, if it waits on anything besides a
    /// fact round.
    signal: Option<ItemSignal>,
}

struct Items<'f, R> {
    results: Vec<Option<R>>,
    suspended: Vec<Suspended<'f, R>>,
    /// Suspended items that hold a signal.
    waiting_elsewhere: usize,
    signals: Signals,
}

impl<'f, R> Items<'f, R> {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            results: Vec::with_capacity(capacity),
            suspended: Vec::new(),
            waiting_elsewhere: 0,
            signals: Signals::default(),
        }
    }

    fn start(&mut self, future: BoxFuture<'f, R>) {
        let mut item = Suspended {
            index: self.results.len(),
            future,
            signal: None,
        };
        let result = match self.signals.poll(&mut item) {
            Poll::Ready(result) => Some(result),
            Poll::Pending => {
                self.waiting_elsewhere += usize::from(item.signal.is_some());
                self.suspended.push(item);
                None
            }
        };
        self.results.push(result);
    }

    /// Polls items that wait only on a fact round when `select` accepts
    /// `None`, and the others when it accepts their signal.
    fn poll_suspended(&mut self, select: impl Fn(Option<&ItemSignal>) -> bool) {
        let Self {
            results,
            suspended,
            waiting_elsewhere,
            signals,
        } = self;
        suspended.retain_mut(|item| {
            if !select(item.signal.as_ref()) {
                return true;
            }
            match signals.poll(item) {
                Poll::Ready(result) => {
                    results[item.index] = Some(result);
                    false
                }
                Poll::Pending => true,
            }
        });
        *waiting_elsewhere = suspended
            .iter()
            .filter(|item| item.signal.is_some())
            .count();
    }
}

/// Wakes the batch and remembers that this item asked for it.
struct SignalState {
    woken: AtomicBool,
    parent: Arc<Mutex<Option<Waker>>>,
}

impl Wake for SignalState {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, Ordering::Release);
        let parent = self.parent.lock().expect("batch waker poisoned").clone();
        if let Some(parent) = parent {
            parent.wake();
        }
    }
}

struct ItemSignal {
    state: Arc<SignalState>,
    waker: Waker,
}

impl ItemSignal {
    fn take_woken(signal: Option<&Self>) -> bool {
        signal.is_some_and(|signal| signal.state.woken.swap(false, Ordering::AcqRel))
    }

    /// Whether nothing outside this signal can wake it, now or later.
    fn is_unused(&self) -> bool {
        // `state` and `waker` hold one reference each.
        let unshared = Arc::strong_count(&self.state) == 2;
        // Pairs with the release in the last clone's drop, so a wake made
        // through that clone is visible below.
        fence(Ordering::Acquire);
        unshared && !self.state.woken.load(Ordering::Acquire)
    }
}

/// Creates one signal per item that needs one. Most items finish or wait only
/// on a fact round without cloning their waker, so they share a spare.
#[derive(Default)]
struct Signals {
    parent: Arc<Mutex<Option<Waker>>>,
    spare: Option<ItemSignal>,
}

impl Signals {
    fn set_parent(&self, waker: &Waker) {
        *self.parent.lock().expect("batch waker poisoned") = Some(waker.clone());
    }

    fn poll<R>(&mut self, item: &mut Suspended<'_, R>) -> Poll<R> {
        let signal = item
            .signal
            .take()
            .or_else(|| self.spare.take())
            .unwrap_or_else(|| {
                let state = Arc::new(SignalState {
                    woken: AtomicBool::new(false),
                    parent: Arc::clone(&self.parent),
                });
                ItemSignal {
                    waker: Waker::from(Arc::clone(&state)),
                    state,
                }
            });
        let poll = item
            .future
            .as_mut()
            .poll(&mut Context::from_waker(&signal.waker));
        if signal.is_unused() {
            self.spare = Some(signal);
        } else if poll.is_pending() {
            item.signal = Some(signal);
        }
        poll
    }
}
