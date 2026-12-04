use crate::{AppState, db};
use mongodb::{
    Collection,
    bson::{Document, doc, oid::ObjectId},
    options::{Acknowledgment, ReturnDocument, WriteConcern},
};
use std::time::Duration;

const LEASE_SECONDS: i64 = 45;
const RENEW_EVERY: Duration = Duration::from_secs(10);
const IDLE_SLEEP: Duration = Duration::from_secs(2);

pub(super) fn enabled() -> bool {
    std::env::var("RUST_DURABLE_REPORT_JOBS")
        .ok()
        .is_some_and(|value| matches!(value.to_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

pub(super) fn prepare_job(document: &mut Document) -> bool {
    let durable = enabled();
    if durable {
        document.extend(doc! {"durable_queue":true,"worker_ready":true,"status":"queued"});
    }
    durable
}

pub(super) fn write_concern() -> WriteConcern {
    WriteConcern::builder()
        .w(Acknowledgment::Majority)
        .journal(true)
        .w_timeout(Duration::from_secs(5))
        .build()
}

fn after(seconds: i64) -> Document {
    doc! {"$dateAdd": {"startDate": "$$NOW", "unit": "second", "amount": seconds}}
}

#[derive(Clone, Copy)]
pub(super) struct Claim {
    pub(super) id: ObjectId,
    token: ObjectId,
}

impl Claim {
    pub(super) fn filter(self) -> Document {
        doc! {"_id": self.id,
        "status": "running",
        "worker_claim": self.token,
        "$expr": {"$gt": ["$worker_lease_until", "$$NOW"]}}
    }

    async fn acquire(
        jobs: &Collection<Document>,
    ) -> mongodb::error::Result<Option<(Self, Document)>> {
        let token = ObjectId::new();
        let job = jobs
            .find_one_and_update(
                doc! {"durable_queue": true, "worker_ready": true, "$or": [
                    {"status": "queued"},
                    {"status": "running", "worker_lease_until": {"$type": "date"},
                        "$expr": {"$lte": ["$worker_lease_until", "$$NOW"]}}
                ]},
                vec![doc! {"$set": {
                    "status": "running", "worker_claim": token, "worker_lease_until": after(LEASE_SECONDS),
                    "started_at": "$$NOW", "updated_at": "$$NOW", "progress_label": "Loading sources",
                    "processed_count": 0, "current_position": 0, "progress_current": 0,
                    "progress_percent": 0,
                }}],
            )
            .sort(doc! {"created_at": 1, "_id": 1})
            .return_document(ReturnDocument::After)
            .write_concern(write_concern())
            .await?;
        Ok(job.and_then(|job| {
            let id = job.get_object_id("_id").ok()?;
            Some((Self { id, token }, job))
        }))
    }

    async fn renewal_loop(self, jobs: &Collection<Document>) {
        loop {
            tokio::time::sleep(RENEW_EVERY).await;
            let renewal = jobs
                .update_one(
                    self.filter(),
                    vec![doc! {"$set": {"worker_lease_until": after(LEASE_SECONDS)}}],
                )
                .write_concern(write_concern());
            let renewed = tokio::time::timeout(RENEW_EVERY, renewal.into_future())
                .await
                .is_ok_and(|result| result.is_ok_and(|result| result.matched_count == 1));
            if !renewed {
                // Let the execution future be dropped. Its writes are fenced by the claim.
                return;
            }
        }
    }
}

async fn discard_stale_preparations(jobs: &Collection<Document>) {
    let _ = jobs
        .update_many(
            doc! {"durable_queue": true, "worker_ready": false, "status": "queued",
            "$expr": {"$lte": ["$created_at", after(-600)]}},
            vec![doc! {"$set": {"status": "failed", "updated_at": "$$NOW",
            "error": "Report submission did not finish. Submit the report again."}}],
        )
        .write_concern(write_concern())
        .await;
}

pub(crate) fn start_worker(state: AppState) {
    if !enabled() {
        return;
    }
    tokio::spawn(async move {
        let jobs = db::collection(&state.web, "report_jobs");
        let mut cleanup_at = tokio::time::Instant::now();
        loop {
            if tokio::time::Instant::now() >= cleanup_at {
                discard_stale_preparations(&jobs).await;
                cleanup_at = tokio::time::Instant::now() + Duration::from_secs(60);
            }
            match Claim::acquire(&jobs).await {
                Ok(Some((claim, document))) => {
                    tokio::select! {
                        _ = claim.renewal_loop(&jobs) => {},
                        _ = super::execute(&state, document, Some(claim)) => {},
                    }
                }
                Ok(None) => tokio::time::sleep(IDLE_SLEEP).await,
                Err(error) => {
                    tracing::warn!(%error, "Unable to claim a report job");
                    tokio::time::sleep(IDLE_SLEEP).await;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use mongodb::{Client, bson::DateTime};

    #[tokio::test]
    #[ignore = "requires disposable MongoDB at TEST_DURABLE_REPORT_MONGO_URI"]
    async fn claims_skip_uncommitted_jobs_and_fence_an_expired_worker() {
        let uri = std::env::var("TEST_DURABLE_REPORT_MONGO_URI").unwrap();
        let client = Client::with_uri_str(uri).await.unwrap();
        let database = client.database(&format!("durable_report_test_{}", ObjectId::new()));
        let jobs = db::collection(&database, "report_jobs");
        let id = ObjectId::new();
        jobs.insert_many([
            doc! { "_id": ObjectId::new(), "status": "queued", "worker_ready": true },
            doc! { "_id": id, "status": "queued", "durable_queue": true, "worker_ready": false },
        ])
        .await
        .unwrap();
        assert!(Claim::acquire(&jobs).await.unwrap().is_none());
        jobs.update_one(
            doc! { "_id": id },
            doc! { "$set": { "worker_ready": true } },
        )
        .await
        .unwrap();

        let (one, two) = tokio::join!(Claim::acquire(&jobs), Claim::acquire(&jobs));
        let original = match (one.unwrap(), two.unwrap()) {
            (Some((claim, _)), None) | (None, Some((claim, _))) => claim,
            _ => panic!("exactly one worker must claim the job"),
        };
        assert_eq!(original.id, id);
        jobs.update_one(
            doc! { "_id": id },
            doc! { "$set": { "worker_lease_until": DateTime::from_millis(0) } },
        )
        .await
        .unwrap();
        assert_eq!(
            jobs.count_documents(original.filter()).await.unwrap(),
            0,
            "an expired worker may no longer publish"
        );
        let (replacement, _) = Claim::acquire(&jobs).await.unwrap().unwrap();
        assert_eq!(replacement.id, original.id);
        assert_ne!(replacement.token, original.token);
        let completed = doc! { "$set": { "status": "completed" } };
        let stale = jobs
            .update_one(original.filter(), completed.clone())
            .await
            .unwrap();
        assert_eq!(stale.matched_count, 0);
        let valid = jobs
            .update_one(replacement.filter(), completed)
            .await
            .unwrap();
        assert_eq!(valid.matched_count, 1);
        assert!(Claim::acquire(&jobs).await.unwrap().is_none());
        database.drop().await.unwrap();
    }
}
