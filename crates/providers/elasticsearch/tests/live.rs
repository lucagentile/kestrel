//! Live smoke test against a real Elasticsearch server with security enabled.
//!
//! Run with:
//!
//! ```text
//! KESTREL_TEST_ELASTICSEARCH_URL=https://localhost:9200 \
//! KESTREL_TEST_ELASTICSEARCH_PASSWORD=<password> \
//!   cargo test -p kestrel-provider-elasticsearch --test live -- --ignored
//! ```
//!
//! `KESTREL_TEST_ELASTICSEARCH_USER` defaults to `elastic`. The server certificate is not checked,
//! except in the step that expects a self-signed certificate to be refused.

use std::env;
use std::sync::Arc;
use std::time::Duration;

use kestrel_core::{
    AuthMethod, CollectionType, ConnectionProfile, ConnectionProvider, CoreError,
    DocumentFindRequest, Environment, InMemorySecretStore, ProviderFactory, SecretKey, SecretStore,
    ServiceKind, TlsMode,
};
use kestrel_provider_elasticsearch::{CLUSTER, ElasticsearchFactory};
use kestrel_provider_http::build_client_without_redirects;
use kestrel_provider_http::reqwest::{Method, header::CONTENT_TYPE};
use uuid::Uuid;

struct Live {
    url: String,
    username: String,
    password: String,
}

impl Live {
    async fn connect(
        &self,
        tls: TlsMode,
        api_key: Option<&str>,
        password: &str,
    ) -> Arc<dyn ConnectionProvider> {
        let secret_key = SecretKey::for_profile(Uuid::new_v4());
        let secrets = InMemorySecretStore::new();
        secrets
            .set(&secret_key, api_key.unwrap_or(password))
            .unwrap();
        let auth = match api_key {
            Some(_) => AuthMethod::ApiToken {
                username: None,
                secret_key,
            },
            None => AuthMethod::Credentials {
                username: self.username.clone(),
                secret_key,
            },
        };
        let mut profile = ConnectionProfile::new(
            "live",
            ServiceKind::Elasticsearch,
            Environment::Dev,
            self.url.clone(),
            auth,
        );
        profile.tls = tls;
        ElasticsearchFactory
            .connect(&profile, Arc::new(secrets))
            .await
            .unwrap()
    }

    async fn admin(&self, method: Method, path: &str, body: String) -> String {
        let response = build_client_without_redirects(false)
            .unwrap()
            .request(method, format!("{}{path}", self.url))
            .basic_auth(&self.username, Some(&self.password))
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{path}: {text}");
        text
    }
}

fn find(collection: &str, skip: u64) -> DocumentFindRequest {
    DocumentFindRequest {
        database: CLUSTER.to_string(),
        collection: collection.to_string(),
        filter: None,
        sort: Some(r#"{"group":"desc","n":"asc"}"#.to_string()),
        projection: None,
        limit: 2,
        skip,
        timeout: Duration::from_secs(30),
        cancel: None,
        read_only: true,
    }
}

#[tokio::test]
#[ignore = "requires a live Elasticsearch server (set KESTREL_TEST_ELASTICSEARCH_URL)"]
async fn live_elasticsearch_roundtrip() {
    let live = Live {
        url: env::var("KESTREL_TEST_ELASTICSEARCH_URL").expect("KESTREL_TEST_ELASTICSEARCH_URL"),
        username: env::var("KESTREL_TEST_ELASTICSEARCH_USER")
            .unwrap_or_else(|_| "elastic".to_string()),
        password: env::var("KESTREL_TEST_ELASTICSEARCH_PASSWORD")
            .expect("KESTREL_TEST_ELASTICSEARCH_PASSWORD"),
    };
    let index = format!("kestrel-live-{}", Uuid::new_v4());
    let alias = format!("{index}-alias");
    live.admin(
        Method::PUT,
        &format!("/{index}"),
        format!(r#"{{"aliases":{{"{alias}":{{}}}}}}"#),
    )
    .await;
    for n in 1..=3 {
        live.admin(
            Method::PUT,
            &format!("/{index}/_doc/{n}?refresh=true"),
            format!(r#"{{"n":{n},"group":{}}}"#, n / 3),
        )
        .await;
    }

    let connection = live.connect(TlsMode::Require, None, &live.password).await;
    connection.test_connection().await.unwrap();
    let documents = connection.as_document().unwrap();

    let collections = documents.list_collections(CLUSTER).await.unwrap();
    let kind = |name: &str| {
        collections
            .iter()
            .find(|collection| collection.name == name)
            .map(|collection| collection.collection_type.clone())
    };
    assert_eq!(kind(&index), Some(CollectionType::Collection));
    assert_eq!(
        kind(&alias),
        Some(CollectionType::Other("alias".to_string()))
    );

    let first = documents.find_documents(find(&alias, 0)).await.unwrap();
    let ids: Vec<_> = first
        .documents
        .iter()
        .filter_map(|d| d.id.clone())
        .collect();
    assert_eq!(ids, ["\"3\"", "\"1\""], "group sorts before n");
    assert_eq!((first.has_more, first.total), (true, Some(3)));
    let last = documents.find_documents(find(&alias, 2)).await.unwrap();
    assert_eq!((last.has_more, last.documents.len()), (false, 1));

    let mut filtered = find(&index, 0);
    filtered.filter = Some(r#"{"term":{"n":2}}"#.to_string());
    filtered.projection = Some(r#"{"includes":["n"]}"#.to_string());
    let filtered = documents.find_documents(filtered).await.unwrap();
    assert_eq!(filtered.documents.len(), 1);
    assert!(!filtered.documents[0].relaxed.contains("group"));

    let mut unknown_field = find(&index, 0);
    unknown_field.sort = Some(r#"{"missing":"asc"}"#.to_string());
    let error = documents.find_documents(unknown_field).await.unwrap_err();
    assert!(
        matches!(&error, CoreError::Query(reason) if reason.contains("missing")),
        "{error}"
    );

    let key = live
        .admin(
            Method::POST,
            "/_security/api_key",
            format!(
                r#"{{"name":"{index}","expiration":"10m","role_descriptors":{{"reader":{{
                    "cluster":[],"index":[{{"names":["{index}*"],
                    "privileges":["read","view_index_metadata"]}}]}}}}}}"#
            ),
        )
        .await;
    let key: serde_json::Value = serde_json::from_str(&key).unwrap();
    let limited = live
        .connect(TlsMode::Require, key["encoded"].as_str(), "")
        .await;
    limited.test_connection().await.unwrap();
    let visible = limited
        .as_document()
        .unwrap()
        .list_collections(CLUSTER)
        .await
        .unwrap();
    assert_eq!(visible.len(), 2, "the key sees only its index and alias");

    let rejected = live.connect(TlsMode::Require, None, "wrong").await;
    assert!(matches!(
        rejected.test_connection().await,
        Err(CoreError::Auth(_))
    ));

    if live.url.starts_with("https://") {
        let verified = live
            .connect(TlsMode::VerifyFull, None, &live.password)
            .await;
        let error = verified.test_connection().await.unwrap_err();
        assert!(error.to_string().contains("not trusted"), "{error}");
    }

    live.admin(Method::DELETE, &format!("/{index}"), String::new())
        .await;
}
