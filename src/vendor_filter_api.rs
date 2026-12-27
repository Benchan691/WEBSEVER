//! Client for the optional Vendor Filter service. A configured service is
//! authoritative, so failures never turn a restricted filter into an unfiltered search.
use crate::{AppState, vendor_matcher};
use reqwest::{Client, StatusCode, Url, redirect::Policy};
use serde_json::{Value, json};
use std::{env, fs, path::Path, time::Duration};

pub const BATCH_SIZE: usize = 64;
const TARGET_BYTES: usize = 8 * 1024 * 1024;
const MAX_BYTES: usize = 15 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const UNAVAILABLE: &str = "The vendor filter API is unavailable. Please try again.";
pub const REJECTED: &str = "The vendor filter API rejected the filter or CSV.";

#[derive(Clone)]
pub struct VendorFilterApi {
    http: Client,
    base: Url,
    token: String,
}

impl VendorFilterApi {
    pub fn from_env() -> Result<Option<Self>, String> {
        let url = env::var("VENDOR_FILTER_API_URL").ok();
        let token_file = env::var("VENDOR_FILTER_API_TOKEN_FILE").ok();
        let ca_file = env::var("VENDOR_FILTER_API_CA_FILE").ok();
        match (url, token_file) {
            (None, None) if ca_file.is_none() => Ok(None),
            (Some(url), Some(path)) if !url.is_empty() && !path.is_empty() => {
                let path = Path::new(&path);
                let metadata = fs::symlink_metadata(path)
                    .map_err(|_| "Cannot read vendor filter API token file.")?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o077 != 0 {
                        return Err("Vendor filter API token file must be owner-only.".into());
                    }
                }
                if !metadata.file_type().is_file() {
                    return Err("Vendor filter API token file must be a regular file.".into());
                }
                let token = fs::read_to_string(path)
                    .map_err(|_| "Cannot read vendor filter API token file.")?
                    .trim()
                    .to_owned();
                let mut client = Self::new(&url, token)?;
                if let Some(path) = ca_file {
                    let pem =
                        fs::read(path).map_err(|_| "Cannot read vendor filter API CA file.")?;
                    let certificate = reqwest::Certificate::from_pem(&pem)
                        .map_err(|_| "Invalid vendor filter API CA certificate.")?;
                    client.http = Client::builder()
                        .no_proxy()
                        .redirect(Policy::none())
                        .timeout(Duration::from_secs(30))
                        .add_root_certificate(certificate)
                        .build()
                        .map_err(|_| "Cannot initialize vendor filter API client.")?;
                }
                Ok(Some(client))
            }
            _ => Err("Set both VENDOR_FILTER_API_URL and VENDOR_FILTER_API_TOKEN_FILE.".into()),
        }
    }

    fn new(url: &str, token: String) -> Result<Self, String> {
        let base = Url::parse(url).map_err(|_| "Invalid vendor filter API URL.")?;
        let loopback = matches!(base.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if !(base.scheme() == "https" || (base.scheme() == "http" && loopback))
            || base.host_str().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || base.path() != "/"
        {
            return Err(
                "Vendor filter API URL must be an HTTPS origin or loopback HTTP origin.".into(),
            );
        }
        if token.is_empty() || !token.bytes().all(|c| c.is_ascii_graphic()) {
            return Err("Invalid vendor filter API token file.".into());
        }
        let http = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| "Cannot initialize vendor filter API client.")?;
        Ok(Self { http, base, token })
    }

    async fn post(
        &self,
        route: &str,
        body: Vec<u8>,
        content_type: &'static str,
    ) -> Result<Value, String> {
        let url = self.base.join(route).map_err(|_| UNAVAILABLE.to_owned())?;
        let mut response = self
            .http
            .post(url)
            .bearer_auth(&self.token)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await
            .map_err(|_| UNAVAILABLE.to_owned())?;
        if !response.status().is_success() {
            tracing::warn!(status = %response.status(), "Vendor filter API request failed");
            return Err(if response.status() == StatusCode::BAD_REQUEST {
                REJECTED.into()
            } else {
                UNAVAILABLE.into()
            });
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
        {
            return Err(UNAVAILABLE.into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| UNAVAILABLE.to_owned())? {
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(UNAVAILABLE.into());
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| UNAVAILABLE.to_owned())
    }

    async fn classify(
        &self,
        filter: &Value,
        documents: &[Value],
    ) -> Result<Vec<Option<Value>>, String> {
        // Older saved profiles can contain null optional fields. The API uses
        // omitted fields for defaults, including empty alias lists.
        let mut filter = filter.clone();
        if let Some(object) = filter.as_object_mut() {
            for key in ["schema_version", "include_possible_matches"] {
                if object.get(key).is_some_and(Value::is_null) {
                    object.remove(key);
                }
            }
        }
        if let Some(rows) = filter["rows"].as_array_mut() {
            for row in rows {
                if let Some(object) = row.as_object_mut() {
                    for key in ["vendor_aliases", "product_aliases"] {
                        if object.get(key).is_some_and(Value::is_null) {
                            object.remove(key);
                        }
                    }
                }
            }
        }
        let mut results = Vec::with_capacity(documents.len());
        let filter_bytes = serde_json::to_vec(&filter)
            .map_err(|_| UNAVAILABLE.to_owned())?
            .len();
        let mut start = 0;
        while start < documents.len() {
            let mut size = filter_bytes.saturating_add(128);
            let mut end = start;
            while end < documents.len() && end - start < BATCH_SIZE {
                let document_size = serde_json::to_vec(&documents[end])
                    .map_err(|_| UNAVAILABLE.to_owned())?
                    .len()
                    .saturating_add(1);
                if size.saturating_add(document_size) > MAX_BYTES {
                    if end == start {
                        return Err("A record exceeds the vendor filter API request limit.".into());
                    }
                    break;
                }
                if end > start && size.saturating_add(document_size) > TARGET_BYTES {
                    break;
                }
                size += document_size;
                end += 1;
            }
            let body = serde_json::to_vec(&json!({
                "filter": filter, "documents": &documents[start..end], "all_rows": false
            }))
            .map_err(|_| UNAVAILABLE.to_owned())?;
            if body.len() > MAX_BYTES {
                return Err("A record exceeds the vendor filter API request limit.".into());
            }
            let response = self
                .post("/api/vendor-product/match", body, "application/json")
                .await?;
            let matches = response["matches"]
                .as_array()
                .ok_or_else(|| UNAVAILABLE.to_owned())?;
            if response["matched"].as_u64() != Some(matches.len() as u64) {
                return Err(UNAVAILABLE.into());
            }
            let mut batch = vec![None; end - start];
            for matched in matches {
                let index = matched["index"]
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|&i| i < batch.len())
                    .ok_or_else(|| UNAVAILABLE.to_owned())?;
                let row = matched["rows"]
                    .as_array()
                    .and_then(|rows| rows.first())
                    .filter(|row| {
                        matches!(
                            row["confidence"].as_str(),
                            Some("confirmed" | "probable" | "possible")
                        ) && row["matched_vendor"].is_string()
                            && row["matched_product"].is_string()
                    })
                    .ok_or_else(|| UNAVAILABLE.to_owned())?;
                if batch[index].is_some() {
                    return Err(UNAVAILABLE.into());
                }
                batch[index] = Some(row.clone());
            }
            results.extend(batch);
            start = end;
        }
        Ok(results)
    }

    pub async fn import(&self, bytes: &[u8]) -> Result<Value, String> {
        self.post("/api/vendor-product/import", bytes.to_vec(), "text/csv")
            .await
    }
}

pub async fn classify_batch(
    state: &AppState,
    filter: &Value,
    documents: &[Value],
) -> Result<Vec<Option<Value>>, String> {
    if filter["enabled"] != true {
        return Ok(vec![None; documents.len()]);
    }
    if let Some(api) = &state.vendor_filter {
        api.classify(filter, documents).await
    } else {
        let inventory = vendor_matcher::PreparedInventory::new(filter);
        Ok(documents
            .iter()
            .map(|doc| inventory.classify(doc))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn rejects_unsafe_origins_and_tokens() {
        assert!(VendorFilterApi::new("http://127.0.0.1:19183", "test".into()).is_ok());
        for url in [
            "http://example.com",
            "https://user@example.com",
            "https://example.com/path",
            "https://example.com/?token=x",
            "file:///tmp/service",
        ] {
            assert!(VendorFilterApi::new(url, "test".into()).is_err());
        }
        assert!(VendorFilterApi::new("https://example.com", "bad token".into()).is_err());
    }

    #[tokio::test]
    async fn batches_and_restores_result_order() {
        async fn match_handler(
            State(calls): State<Arc<AtomicUsize>>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> Json<Value> {
            assert_eq!(headers["authorization"], "Bearer test-key");
            assert_eq!(body["all_rows"], false);
            assert!(body["filter"].get("include_possible_matches").is_none());
            assert!(body["filter"]["rows"][0].get("vendor_aliases").is_none());
            calls.fetch_add(1, Ordering::SeqCst);
            let matches = body["documents"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
                .rev()
                .filter(|(_, doc)| doc["keep"] == true)
                .map(|(index, _)| {
                    json!({"index":index,"rows":[{
                        "confidence":"confirmed","matched_vendor":"Acme","matched_product":"Widget"
                    }]})
                })
                .collect::<Vec<_>>();
            Json(json!({"matched":matches.len(),"matches":matches}))
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/api/vendor-product/match", post(match_handler))
            .with_state(calls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let api = VendorFilterApi::new(&format!("http://{address}"), "test-key".into()).unwrap();
        let docs = (0..130)
            .map(|i| json!({"keep": i % 2 == 0}))
            .collect::<Vec<_>>();
        let result = api
            .classify(&json!({"enabled":true,"include_possible_matches":null,"rows":[{"vendor":"Acme","product":"Widget","vendor_aliases":null}]}), &docs)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(result.len(), 130);
        for (i, matched) in result.iter().enumerate() {
            assert_eq!(matched.is_some(), i % 2 == 0);
        }
        server.abort();
    }

    #[tokio::test]
    async fn malformed_or_failed_responses_do_not_bypass_filtering() {
        async fn malformed() -> Json<Value> {
            Json(json!({"matched":2,"matches":[
                {"index":0,"rows":[{"confidence":"confirmed","matched_vendor":"A","matched_product":"B"}]},
                {"index":0,"rows":[{"confidence":"confirmed","matched_vendor":"A","matched_product":"B"}]}
            ]}))
        }
        let app = Router::new().route("/api/vendor-product/match", post(malformed));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let api = VendorFilterApi::new(&format!("http://{address}"), "test-key".into()).unwrap();
        let filter = json!({"enabled":true,"rows":[]});
        assert!(api.classify(&filter, &[json!({})]).await.is_err());
        server.abort();
        let _ = server.await;
        assert!(api.classify(&filter, &[json!({})]).await.is_err());
    }
}
