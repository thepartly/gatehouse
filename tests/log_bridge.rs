//! Security events reach a `log` logger when no tracing subscriber exists.
//!
//! This file holds one test because it needs a process in which no other test
//! has installed a subscriber.
#![cfg(feature = "tracing")]

use gatehouse::{EvaluationSession, PermissionChecker, PolicyBuilder, PolicyDomain};
use std::sync::Mutex;

struct Domain;

impl PolicyDomain for Domain {
    type Subject = ();
    type Action = ();
    type Resource = ();
    type Context = ();
}

struct SecurityLog(Mutex<Vec<String>>);

impl log::Log for SecurityLog {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.target() == "gatehouse::security"
    }
    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            self.0.lock().unwrap().push(record.args().to_string());
        }
    }
    fn flush(&self) {}
}

static LOG: SecurityLog = SecurityLog(Mutex::new(Vec::new()));

#[tokio::test]
async fn security_events_reach_a_logger_without_a_subscriber() {
    log::set_logger(&LOG).unwrap();
    log::set_max_level(log::LevelFilter::Trace);

    let mut checker = PermissionChecker::<Domain>::new();
    checker.add_policy(PolicyBuilder::<Domain>::new("Everyone").allow_all());
    let session = EvaluationSession::empty();
    let bound = checker.bind(&session, &(), &(), &());

    for (events, batch) in [(1, false), (2, true)] {
        if batch {
            assert_eq!(bound.evaluate([(), ()]).await.len(), 2);
        } else {
            assert!(bound.check(&()).await.is_granted());
        }
        let records = std::mem::take(&mut *LOG.0.lock().unwrap());
        assert_eq!(records.len(), events, "{records:?}");
        assert!(records[0].contains("Everyone"), "{records:?}");
    }
}
