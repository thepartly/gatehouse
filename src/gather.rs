//! Evaluates the items of a batch concurrently and combines their fact loads,
//! for policies that opt in with `combines_fact_loads`.
//!
//! Each item is an independent future. An item that asks for an unresolved fact
//! files a request and suspends. Once every started item waits on a fact and no
//! more items can start, the requests are dispatched as one load per key type.
//! Loads go through the session, which deduplicates and caches the keys, and
//! the requesting items resume and read the cache.
//!
//! A load belongs to the requests it serves. Dropping the last of them drops
//! the load, so a policy that abandons a fact cancels it as it would outside a
//! batch.
//!
//! No executor is involved: the caller's task polls everything, so this works
//! on any async runtime.

use crate::{EvaluationSession, FactKey};
use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashSet};
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker};

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

type Keys = Box<dyn Any + Send>;
type Loader = fn(EvaluationSession, Vec<Keys>) -> BoxFuture<'static, ()>;

fn load_keys<K: FactKey>(
    session: EvaluationSession,
    requested: Vec<Keys>,
) -> BoxFuture<'static, ()> {
    Box::pin(async move {
        let mut seen = HashSet::new();
        let mut unique = Vec::new();
        for keys in &requested {
            let keys = keys
                .downcast_ref::<Vec<K>>()
                .expect("requests are grouped by key type");
            unique.extend(keys.iter().filter(|key| seen.insert(*key)).cloned());
        }
        drop(seen);
        drop(requested);
        session.get_many(&unique).await;
    })
}

struct Request {
    item: usize,
    waker: Waker,
    /// The load serving this request, once dispatched.
    load: Option<u64>,
}

/// The keys of a request that waits for the next dispatch.
struct Undispatched {
    request: u64,
    key_type: TypeId,
    keys: Keys,
    loader: Loader,
}

struct Load {
    id: u64,
    /// Requests that still want the result.
    consumers: usize,
    /// Taken while the load is being polled.
    future: Option<BoxFuture<'static, ()>>,
}

#[derive(Default)]
struct Requests {
    next_id: u64,
    /// Unfinished requests, in the order they were made.
    pending: BTreeMap<u64, Request>,
    /// Requests made since the last dispatch, including ones withdrawn since,
    /// which are no longer in `pending`.
    undispatched: Vec<Undispatched>,
    /// The number of unfinished requests of each started item.
    per_item: Vec<usize>,
    loads: Vec<Load>,
}

impl Requests {
    fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }
}

#[derive(Default)]
pub(crate) struct Gather {
    requests: Mutex<Requests>,
}

/// Identifies one item of a gathered batch to its evaluation context.
#[derive(Clone, Copy)]
pub(crate) struct GatherItem<'a> {
    gather: &'a Gather,
    index: usize,
}

impl GatherItem<'_> {
    /// Adds `keys` to the next load of their type and waits until it is done.
    pub(crate) async fn load<K: FactKey>(self, keys: &[K]) {
        // Cloned before locking, because `Clone` is caller code.
        let mut keys = Some(keys.to_vec());
        let mut request: Option<RequestGuard<'_>> = None;
        poll_fn(|cx| {
            if let Some(request) = &request {
                return self.gather.poll_request(request.id, cx.waker());
            }
            let keys = keys.take().expect("a request is filed once");
            request = Some(self.gather.file(self.index, keys, cx.waker().clone()));
            Poll::Pending
        })
        .await;
    }
}

/// Withdraws a request when the policy stops waiting for it.
struct RequestGuard<'a> {
    gather: &'a Gather,
    id: u64,
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        // Dropped after the lock is released: a load's future is caller code,
        // and cancelling it wakes other waiters of the same keys.
        let _withdrawn = self.gather.withdraw(self.id);
    }
}

impl Gather {
    fn requests(&self) -> MutexGuard<'_, Requests> {
        self.requests.lock().expect("fact requests poisoned")
    }

    pub(crate) fn item(&self, index: usize) -> GatherItem<'_> {
        GatherItem {
            gather: self,
            index,
        }
    }

    fn file<K: FactKey>(&self, item: usize, keys: Vec<K>, waker: Waker) -> RequestGuard<'_> {
        let mut requests = self.requests();
        let id = requests.next_id();
        requests.per_item[item] += 1;
        let load = None;
        requests.pending.insert(id, Request { item, waker, load });
        requests.undispatched.push(Undispatched {
            request: id,
            key_type: TypeId::of::<K>(),
            keys: Box::new(keys),
            loader: load_keys::<K>,
        });
        RequestGuard { gather: self, id }
    }

    /// Ready once the request's load is done, which removes the request.
    fn poll_request(&self, id: u64, waker: &Waker) -> Poll<()> {
        match self.requests().pending.get_mut(&id) {
            Some(request) => {
                request.waker.clone_from(waker);
                Poll::Pending
            }
            None => Poll::Ready(()),
        }
    }

    /// Removes a request, returning what it leaves for the caller to drop.
    fn withdraw(&self, id: u64) -> (Option<Request>, Option<Load>) {
        let mut requests = self.requests();
        let Some(request) = requests.pending.remove(&id) else {
            return (None, None);
        };
        requests.per_item[request.item] -= 1;
        let mut abandoned = None;
        if let Some(load_id) = request.load {
            let position = requests.loads.iter().position(|load| load.id == load_id);
            if let Some(position) = position {
                requests.loads[position].consumers -= 1;
                if requests.loads[position].consumers == 0 {
                    abandoned = Some(requests.loads.remove(position));
                }
            }
        }
        (Some(request), abandoned)
    }

    /// Turns the undispatched requests into one load per key type.
    fn dispatch(&self, session: &EvaluationSession) {
        let mut requests = self.requests();
        let mut groups: Vec<(TypeId, Loader, u64, Vec<Keys>)> = Vec::new();
        for wanted in std::mem::take(&mut requests.undispatched) {
            if !requests.pending.contains_key(&wanted.request) {
                continue;
            }
            let position = groups.iter().position(|(id, ..)| *id == wanted.key_type);
            let group = position.unwrap_or_else(|| {
                let load_id = requests.next_id();
                groups.push((wanted.key_type, wanted.loader, load_id, Vec::new()));
                groups.len() - 1
            });
            let (_, _, load_id, keys) = &mut groups[group];
            keys.push(wanted.keys);
            if let Some(request) = requests.pending.get_mut(&wanted.request) {
                request.load = Some(*load_id);
            }
        }
        for (_, loader, id, keys) in groups {
            requests.loads.push(Load {
                id,
                consumers: keys.len(),
                future: Some(loader(session.clone(), keys)),
            });
        }
    }

    /// Polls every load. Finishing one wakes the items it served.
    fn poll_loads(&self, cx: &mut Context<'_>) {
        let polling: Vec<_> = self
            .requests()
            .loads
            .iter_mut()
            .filter_map(|load| Some((load.id, load.future.take()?)))
            .collect();
        for (id, mut future) in polling {
            // Polled without the lock, because a source is caller code.
            let done = future.as_mut().poll(cx).is_ready();
            let mut requests = self.requests();
            if done {
                let woken = requests.finish(id);
                drop(requests);
                woken.into_iter().for_each(Waker::wake);
            } else if let Some(load) = requests.loads.iter_mut().find(|load| load.id == id) {
                load.future = Some(future);
            }
        }
    }

    /// Runs every item to completion and returns the results in item order.
    ///
    /// `start` creates the future of the item at an index.
    pub(crate) async fn drive<'f, R>(
        &self,
        session: &EvaluationSession,
        items: impl ExactSizeIterator<Item = BoxFuture<'f, R>>,
    ) -> Vec<R> {
        self.requests().per_item = vec![0; items.len()];
        let mut results: Vec<Option<R>> = Vec::new();
        results.resize_with(items.len(), || None);
        let woken = Arc::new(Woken::default());
        let mut unstarted = items.enumerate().fuse();
        let mut started: Vec<Started<'f, R>> = Vec::with_capacity(results.len());
        let mut running = 0;
        // Running items that wait on something other than a fact.
        let mut waiting_elsewhere = 0;

        poll_fn(|cx| {
            woken.set_batch(cx.waker());
            loop {
                for index in woken.take() {
                    let item = &mut started[index];
                    let Some(future) = &mut item.future else {
                        continue;
                    };
                    item.signal.queued.store(false, Ordering::Release);
                    let poll = future.as_mut().poll(&mut Context::from_waker(&item.waker));
                    let was_elsewhere = item.waits_elsewhere;
                    item.waits_elsewhere = false;
                    if let Poll::Ready(result) = poll {
                        results[index] = Some(result);
                        item.future = None;
                        running -= 1;
                    } else {
                        item.waits_elsewhere = self.requests().per_item[index] == 0;
                    }
                    waiting_elsewhere -= usize::from(was_elsewhere);
                    waiting_elsewhere += usize::from(item.waits_elsewhere);
                }

                // An item that waits on anything but a fact holds back new
                // items, so a policy that does its own I/O before asking for a
                // fact is not fanned out.
                if waiting_elsewhere == 0 {
                    if let Some((index, future)) = unstarted.next() {
                        started.push(Started::new(index, future, &woken));
                        running += 1;
                        continue;
                    }
                }

                break;
            }
            self.dispatch(session);
            // Items woken by a finished load also wake the batch, so they are
            // polled on its next turn.
            self.poll_loads(cx);
            if running == 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;

        results
            .into_iter()
            .map(|result| result.expect("every item completed"))
            .collect()
    }
}

impl Requests {
    /// Removes a finished load and its requests, returning their wakers.
    fn finish(&mut self, load_id: u64) -> Vec<Waker> {
        self.loads.retain(|load| load.id != load_id);
        let served: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, request)| request.load == Some(load_id))
            .map(|(id, _)| *id)
            .collect();
        served
            .into_iter()
            .filter_map(|id| self.pending.remove(&id))
            .map(|request| {
                self.per_item[request.item] -= 1;
                request.waker
            })
            .collect()
    }
}

struct Started<'f, R> {
    /// `None` once the item is done.
    future: Option<BoxFuture<'f, R>>,
    waits_elsewhere: bool,
    signal: Arc<Signal>,
    waker: Waker,
}

impl<'f, R> Started<'f, R> {
    /// Creates an item that is due its first poll.
    fn new(index: usize, future: BoxFuture<'f, R>, woken: &Arc<Woken>) -> Self {
        let signal = Arc::new(Signal {
            index,
            queued: AtomicBool::new(true),
            woken: Arc::clone(woken),
        });
        woken.items().push(index);
        Self {
            future: Some(future),
            waits_elsewhere: false,
            waker: Waker::from(Arc::clone(&signal)),
            signal,
        }
    }
}

/// The items due a poll, and the task to wake when one is added.
#[derive(Default)]
struct Woken {
    items: Mutex<Vec<usize>>,
    batch: Mutex<Option<Waker>>,
}

impl Woken {
    fn items(&self) -> MutexGuard<'_, Vec<usize>> {
        self.items.lock().expect("woken items poisoned")
    }
    fn take(&self) -> Vec<usize> {
        std::mem::take(&mut *self.items())
    }
    fn set_batch(&self, waker: &Waker) {
        *self.batch.lock().expect("batch waker poisoned") = Some(waker.clone());
    }
}

/// Wakes the batch on behalf of one item.
struct Signal {
    index: usize,
    queued: AtomicBool,
    woken: Arc<Woken>,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if self.queued.swap(true, Ordering::AcqRel) {
            return;
        }
        self.woken.items().push(self.index);
        let batch = self
            .woken
            .batch
            .lock()
            .expect("batch waker poisoned")
            .clone();
        if let Some(batch) = batch {
            batch.wake();
        }
    }
}
