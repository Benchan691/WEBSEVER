use crate::config::Config;
use axum::{
    Router,
    extract::{OriginalUri, Request, State},
    http::{Uri, header::HOST, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
};
use serde_json::Value;

#[derive(Clone)]
pub(crate) struct HttpsRedirect {
    from: Authority,
    origin: String,
}

impl HttpsRedirect {
    pub(crate) fn from_config(config: &Config) -> Result<Option<Self>, &'static str> {
        let from = config.value(
            "HTTPS_REDIRECT_FROM",
            "/https_redirect/from_host",
            Value::Null,
        );
        let to = config.value(
            "HTTPS_REDIRECT_TO",
            "/https_redirect/to_origin",
            Value::Null,
        );
        match (from, to) {
            (Value::Null, Value::Null) => Ok(None),
            (Value::String(from), Value::String(to)) => Self::new(&from, &to).map(Some),
            _ => Err("HTTPS_REDIRECT_FROM and HTTPS_REDIRECT_TO must be configured together"),
        }
    }

    fn new(from: &str, to: &str) -> Result<Self, &'static str> {
        let from = from
            .parse::<Authority>()
            .ok()
            .filter(|host| !host.as_str().contains('@'))
            .ok_or("HTTPS_REDIRECT_FROM must be an HTTP host, with its port if needed")?;
        let to = to.parse::<Uri>().map_err(|_| "Invalid HTTPS_REDIRECT_TO")?;
        let authority = to
            .authority()
            .filter(|host| !host.as_str().contains('@'))
            .filter(|_| {
                to.scheme_str() == Some("https") && to.path() == "/" && to.query().is_none()
            })
            .ok_or("HTTPS_REDIRECT_TO must be an HTTPS origin")?;
        if from.as_str().eq_ignore_ascii_case(authority.as_str()) {
            return Err("HTTPS redirect hosts must be different");
        }
        Ok(Self {
            from,
            origin: format!("https://{authority}"),
        })
    }

    pub(crate) fn apply(self, app: Router) -> Router {
        app.layer(middleware::from_fn_with_state(self, redirect))
    }
}

async fn redirect(State(config): State<HttpsRedirect>, request: Request, next: Next) -> Response {
    let uri = request
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| request.uri(), |original| &original.0);
    let host = uri.authority().map(Authority::as_str).or_else(|| {
        request
            .headers()
            .get(HOST)
            .and_then(|host| host.to_str().ok())
    });
    if host.is_some_and(|host| host.eq_ignore_ascii_case(config.from.as_str())) {
        let path = uri
            .path_and_query()
            .map(|path| path.as_str())
            .filter(|path| path.starts_with('/'))
            .unwrap_or("/");
        return Redirect::permanent(&format!("{}{path}", config.origin)).into_response();
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{StatusCode, header::LOCATION},
        routing::get,
    };
    use tower::ServiceExt;

    fn router() -> Router {
        let redirect =
            HttpsRedirect::new("legacy.example:9100", "https://portal.example/").unwrap();
        redirect.apply(Router::new().nest(
            "/portal",
            Router::new().route("/login", get(|| async { "Sign in" })),
        ))
    }

    #[tokio::test]
    async fn original_address_redirects_with_the_full_path_and_query() {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri("/portal/login?next=%2Freviews%3Fpage%3D2")
                    .header(HOST, "legacy.example:9100")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            response.headers()[LOCATION],
            "https://portal.example/portal/login?next=%2Freviews%3Fpage%3D2"
        );
    }

    #[tokio::test]
    async fn proxy_and_loopback_hosts_serve_the_application() {
        for host in ["portal.example", "127.0.0.1:9100"] {
            let response = router()
                .oneshot(
                    Request::builder()
                        .uri("/portal/login")
                        .header(HOST, host)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
    }
}
