use crate::{AppState, db};
use mongodb::{
    bson::{DateTime, doc, oid::ObjectId},
    error::{ErrorKind, WriteFailure},
    options::{Acknowledgment, WriteConcern},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    sync::{Arc, Mutex},
};
use tokio::time::{Duration, Instant, interval, timeout};

const ID: &str = "scheduled-mail";
const SERVER_LEASE_MS: i64 = 90_000;
const LOCAL_LEASE: Duration = Duration::from_secs(75);
const RENEW: Duration = Duration::from_secs(15);
const SMTP_TIMEOUT: Duration = Duration::from_secs(12);

tokio::task_local! { static DEADLINE: Arc<Mutex<Instant>>; }

pub(super) fn concern() -> WriteConcern {
    WriteConcern::builder()
        .w(Acknowledgment::Majority)
        .journal(true)
        .w_timeout(Duration::from_secs(5))
        .build()
}

async fn acquire(state: &AppState, owner: ObjectId, acquire_expired: bool) -> Option<Instant> {
    let leases = db::collection(&state.web, "ha_scheduler");
    let filter = if acquire_expired {
        let _ = timeout(
            Duration::from_secs(5),
            leases
                .update_one(
                    doc! { "_id": ID },
                    doc! { "$setOnInsert": { "expires": DateTime::from_millis(0) } },
                )
                .upsert(true)
                .write_concern(concern()),
        )
        .await;
        doc! { "_id": ID, "$or": [
            {"owner": owner}, {"$expr": {"$lte": ["$expires", "$$NOW"]}}
        ] }
    } else {
        doc! { "_id": ID, "owner": owner, "$expr": {"$gt": ["$expires", "$$NOW"]} }
    };
    let started = Instant::now();
    let renewal = leases
        .update_one(
            filter,
            vec![doc! { "$set": {
                "owner": owner, "expires": {"$add": ["$$NOW", SERVER_LEASE_MS]},
            }}],
        )
        .write_concern(concern());
    let result = timeout(Duration::from_secs(5), renewal).await.ok()?.ok()?;
    (result.matched_count == 1).then_some(started + LOCAL_LEASE)
}

pub(super) async fn run(state: &AppState, owner: ObjectId, tick: impl Future<Output = ()>) {
    let Some(deadline) = acquire(state, owner, true).await else {
        return;
    };
    let deadline = Arc::new(Mutex::new(deadline));
    let renew = async {
        let mut timer = interval(RENEW);
        timer.tick().await;
        loop {
            timer.tick().await;
            let Some(next) = acquire(state, owner, false).await else {
                *deadline.lock().expect("scheduler lease") = Instant::now();
                return;
            };
            *deadline.lock().expect("scheduler lease") = next;
        }
    };
    tokio::select! {
        _ = renew => tracing::warn!("Lost the CITIC_VULNEWS mail scheduler lease"),
        _ = DEADLINE.scope(deadline.clone(), tick) => {}
    }
}

pub(crate) fn allowed() -> bool {
    DEADLINE
        .try_with(|expiry| *expiry.lock().expect("scheduler lease") > Instant::now() + SMTP_TIMEOUT)
        .unwrap_or(true)
}

pub(crate) fn smtp_timeout() -> Option<Duration> {
    DEADLINE.try_with(|_| SMTP_TIMEOUT).ok()
}

fn duplicate(error: &mongodb::error::Error) -> bool {
    match error.kind.as_ref() {
        ErrorKind::Write(WriteFailure::WriteError(err)) => err.code == 11000,
        ErrorKind::Command(err) => err.code == 11000,
        _ => false,
    }
}

// SMTP can accept a message even when its acknowledgement is lost. Keep an
// unresolved attempt for Operations rather than retrying an uncertain send.
pub(crate) async fn delivery(
    state: &AppState,
    identity: Value,
    send: impl Future<Output = Result<(), String>>,
) -> Result<(), String> {
    if DEADLINE.try_with(|_| ()).is_err() {
        return send.await;
    }
    if !allowed() {
        return Err("Mail scheduler lease expired".into());
    }
    let id = format!("{:x}", Sha256::digest(identity.to_string().as_bytes()));
    let attempts = db::collection(&state.web, "ha_mail_attempts");
    if let Err(error) = attempts
        .insert_one(doc! {
            "_id": &id, "state": "attempting", "started_at": DateTime::now(),
        })
        .write_concern(concern())
        .await
    {
        if !duplicate(&error) {
            return Err("Could not record the scheduled mail attempt".into());
        }
        let record = attempts
            .find_one(doc! {"_id": &id})
            .await
            .map_err(|_| "Could not read the scheduled mail attempt")?;
        return if record.is_some_and(|record| record.get_str("state") == Ok("accepted")) {
            Ok(())
        } else {
            Err(format!("Scheduled mail attempt {id} needs delivery review"))
        };
    }
    if !allowed() {
        // The send future has not started, so a future holder can safely retry.
        let _ = attempts
            .delete_one(doc! {"_id": &id, "state": "attempting"})
            .write_concern(concern())
            .await;
        return Err("Mail scheduler lease expired".into());
    }
    let outcome = send.await;
    let phase = if outcome.is_ok() {
        "accepted"
    } else {
        "review"
    };
    attempts
        .update_one(
            doc! {"_id": &id},
            doc! {"$set": {
                "state":phase, "finished_at":DateTime::now(),
            }},
        )
        .write_concern(concern())
        .await
        .map_err(|_| "Could not record the scheduled mail outcome")?;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reviews::search_tests::test_state;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    #[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for a disposable replica set"]
    async fn only_the_lease_holder_can_send_and_replay_uses_the_saved_attempt() {
        let state = test_state().await;
        let first = ObjectId::new();
        let second = ObjectId::new();
        let (a, b) = tokio::join!(acquire(&state, first, true), acquire(&state, second, true));
        assert_ne!(a.is_some(), b.is_some());
        let (winner, other) = if a.is_some() {
            (first, second)
        } else {
            (second, first)
        };
        let attempts = AtomicUsize::new(0);
        run(&state, other, async {
            panic!("the second host must wait for expiry")
        })
        .await;
        let identity = serde_json::json!(["fixture", "same delivery"]);
        let send = || async {
            attempts.fetch_add(1, Ordering::Relaxed);
            Ok(())
        };
        run(&state, winner, async {
            assert!(allowed());
            delivery(&state, identity.clone(), send()).await.unwrap();
        })
        .await;
        db::collection(&state.web, "ha_scheduler")
            .update_one(
                doc! {"_id": ID},
                doc! {"$set": {"expires": DateTime::from_millis(0)}},
            )
            .await
            .unwrap();
        run(&state, other, async {
            delivery(&state, identity.clone(), send()).await.unwrap();
        })
        .await;
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        state.web.drop().await.unwrap();
    }
}
