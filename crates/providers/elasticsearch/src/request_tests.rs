//! What the provider sends, checked against a local server that answers with fixed responses.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kestrel_core::{
    AuthMethod, ConnectionProfile, ConnectionProvider, CoreError, CoreResult,
    DocumentAggregateRequest, DocumentFindRequest, DocumentPage, Environment, InMemorySecretStore,
    ProviderFactory, SecretKey, SecretStore, ServiceKind, TlsMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{CLUSTER, ElasticsearchFactory};

const EMPTY_PAGE: &str = r#"{"took":1,"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}"#;
const NO_MONITOR_PRIVILEGE: &str =
    r#"{"error":{"type":"security_exception","reason":"unauthorized"},"status":403}"#;

/// `None` accepts the request and never answers.
type Answer = Option<(u16, &'static str)>;

struct Server {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    async fn start(answer: Answer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let mut request = String::new();
                    let mut buffer = [0; 4096];
                    while !is_complete(&request) {
                        let read = stream.read(&mut buffer).await.unwrap();
                        request.push_str(std::str::from_utf8(&buffer[..read]).unwrap());
                    }
                    recorded.lock().unwrap().push(request);
                    match answer {
                        Some((status, body)) => {
                            let response = format!(
                                "HTTP/1.1 {status} Status\r\nlocation: /orders/_doc\r\ncontent-length: {}\r\n\
                                 connection: close\r\n\r\n{body}",
                                body.len()
                            );
                            stream.write_all(response.as_bytes()).await.unwrap();
                        }
                        None => std::future::pending().await,
                    }
                });
            }
        });
        Self { port, requests }
    }

    async fn connect(&self, auth: AuthMethod) -> Arc<dyn ConnectionProvider> {
        let mut profile = ConnectionProfile::new(
            "search",
            ServiceKind::Elasticsearch,
            Environment::Dev,
            "127.0.0.1",
            auth,
        );
        profile.port = Some(self.port);
        profile.tls = TlsMode::Disable;
        let secrets = InMemorySecretStore::new();
        if let Some(key) = profile.auth.secret_key() {
            secrets.set(key, "s3cret").unwrap();
        }
        ElasticsearchFactory
            .connect(&profile, Arc::new(secrets))
            .await
            .unwrap()
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

fn is_complete(request: &str) -> bool {
    let Some((head, body)) = request.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .map_or(0, |length| length.parse().unwrap());
    body.len() >= length
}

fn basic(username: &str) -> AuthMethod {
    AuthMethod::Credentials {
        username: username.to_string(),
        secret_key: SecretKey::for_profile(Uuid::new_v4()),
    }
}

fn find(collection: &str) -> DocumentFindRequest {
    DocumentFindRequest {
        database: CLUSTER.to_string(),
        collection: collection.to_string(),
        filter: None,
        sort: None,
        projection: None,
        limit: 50,
        skip: 0,
        timeout: Duration::from_secs(5),
        cancel: None,
        read_only: true,
    }
}

async fn search(server: &Server, request: DocumentFindRequest) -> CoreResult<DocumentPage> {
    let documents = server.connect(basic("")).await.as_document().unwrap();
    documents.find_documents(request).await
}

#[tokio::test]
async fn each_sign_in_method_sends_its_own_header() {
    let api_key = AuthMethod::ApiToken {
        username: None,
        secret_key: SecretKey::for_profile(Uuid::new_v4()),
    };
    for (auth, expected) in [
        (
            basic("elastic"),
            Some("authorization: Basic ZWxhc3RpYzpzM2NyZXQ="),
        ),
        (api_key, Some("authorization: ApiKey s3cret")),
        (basic(""), None),
    ] {
        let server = Server::start(Some((200, r#"{"version":{"number":"9.1.5"}}"#))).await;
        server.connect(auth).await.test_connection().await.unwrap();
        let requests = server.requests();
        let sent = requests[0]
            .lines()
            .find(|line| line.to_ascii_lowercase().starts_with("authorization:"));
        assert_eq!(sent, expected);
    }
}

#[tokio::test]
async fn the_connection_test_tells_real_failures_from_a_limited_key() {
    for (answer, accepted) in [
        ((403, NO_MONITOR_PRIVILEGE), true),
        ((403, "<html>blocked by proxy</html>"), false),
        ((401, r#"{"error":{"reason":"bad password"}}"#), false),
        ((200, r#"{"hello":"world"}"#), false),
        ((200, "<html>a website</html>"), false),
    ] {
        let server = Server::start(Some(answer)).await;
        let result = server
            .connect(basic("elastic"))
            .await
            .test_connection()
            .await;
        assert_eq!(result.is_ok(), accepted, "{answer:?} gave {result:?}");
    }
}

#[tokio::test]
async fn a_search_goes_to_one_index_and_refuses_partial_results() {
    let server = Server::start(Some((200, EMPTY_PAGE))).await;
    search(&server, find("logs/2026")).await.unwrap();
    let request = server.requests().remove(0);
    assert!(
        request.starts_with("POST /logs%2F2026/_search?allow_partial_search_results=false HTTP"),
        "{request}"
    );

    for name in ["", "_all", ".", "..", "*", "logs-*", "orders,customers"] {
        let result = search(&server, find(name)).await;
        assert!(
            matches!(result, Err(CoreError::Query(_))),
            "{name}: {result:?}"
        );
    }
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn stopping_a_search_ends_it_at_once() {
    let server = Server::start(None).await;
    let cancel = CancellationToken::new();
    let mut request = find("orders");
    request.cancel = Some(cancel.clone());
    let stop = async {
        while server.requests().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cancel.cancel();
    };
    let (result, ()) = tokio::join!(search(&server, request), stop);
    assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
}

#[tokio::test]
async fn a_search_without_an_answer_times_out() {
    let server = Server::start(None).await;
    let mut request = find("orders");
    request.timeout = Duration::from_millis(100);
    let result = search(&server, request).await;
    assert!(matches!(result, Err(CoreError::Timeout)), "{result:?}");
}

#[tokio::test]
async fn writes_are_refused_without_contacting_the_server() {
    let server = Server::start(Some((200, "{}"))).await;
    let connection = server.connect(basic("elastic")).await;
    assert!(!connection.read_only(), "the profile itself allows writes");
    let documents = connection.as_document().unwrap();

    let insert = documents.insert_document(CLUSTER, "orders", "{}").await;
    let replace = documents
        .replace_document(CLUSTER, "orders", "\"1\"", "{}")
        .await;
    let delete = documents.delete_document(CLUSTER, "orders", "\"1\"").await;
    let aggregate = documents
        .aggregate(DocumentAggregateRequest {
            database: CLUSTER.to_string(),
            collection: "orders".to_string(),
            pipeline: r#"[{"$out":"copy"}]"#.to_string(),
            limit: 50,
            skip: 0,
            timeout: Duration::from_secs(5),
            cancel: None,
            read_only: false,
        })
        .await;
    assert!(matches!(insert, Err(CoreError::Unsupported(_))));
    assert!(matches!(replace, Err(CoreError::Unsupported(_))));
    assert!(matches!(delete, Err(CoreError::Unsupported(_))));
    assert!(matches!(aggregate, Err(CoreError::Unsupported(_))));
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn a_redirect_is_reported_and_never_followed() {
    for status in [302, 307, 308] {
        let server = Server::start(Some((status, ""))).await;
        let error = search(&server, find("orders")).await.unwrap_err();
        assert!(error.to_string().contains("redirect"), "{error}");
        assert_eq!(server.requests().len(), 1);
    }
}

#[tokio::test]
async fn a_secret_that_the_server_repeats_is_removed_from_the_error() {
    let api_key = AuthMethod::ApiToken {
        username: None,
        secret_key: SecretKey::for_profile(Uuid::new_v4()),
    };
    for auth in [basic("elastic"), api_key] {
        for body in [
            r#"{"error":{"reason":"invalid key s3cret"}}"#,
            "proxy saw s3cret or ZWxhc3RpYzpzM2NyZXQ=",
        ] {
            let server = Server::start(Some((401, body))).await;
            let error = server
                .connect(auth.clone())
                .await
                .test_connection()
                .await
                .unwrap_err()
                .to_string();
            assert!(!error.contains("s3cret"), "{error}");
            if matches!(auth, AuthMethod::Credentials { .. }) {
                assert!(!error.contains("ZWxhc3Rp"), "{error}");
            }
            assert!(error.contains("<redacted>"), "{error}");
        }
    }
}

#[tokio::test]
async fn an_unexpected_response_is_reported_without_its_values() {
    let server = Server::start(Some((200, r#"{"took":"private","indices":"private"}"#))).await;
    let documents = server
        .connect(basic("elastic"))
        .await
        .as_document()
        .unwrap();
    let search = documents.find_documents(find("orders")).await.unwrap_err();
    let list = documents.list_collections(CLUSTER).await.unwrap_err();
    for error in [search.to_string(), list.to_string()] {
        assert!(error.contains("line 1 column"), "{error}");
        assert!(!error.contains("private"), "{error}");
    }
}
