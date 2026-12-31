//! Elasticsearch connection, index listing and search.

use std::future::Future;
use std::sync::Arc;

use async_trait::async_trait;
use kestrel_core::{
    AuthMethod, CollectionIndexInfo, CollectionRef, CollectionType, ConnectionProfile,
    ConnectionProvider, CoreError, CoreResult, DocumentAggregateRequest, DocumentFindRequest,
    DocumentPage, DocumentProvider, ProviderFactory, SecretStore, ServiceKind,
};
use kestrel_provider_http::encode_segment;
use kestrel_provider_http::reqwest::{RequestBuilder, StatusCode, header::CONTENT_TYPE};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::error::{
    is_missing_privilege, map_response_error, map_transport_error, unexpected_response,
};
use crate::search;
use crate::target::Target;

/// Name of the single database that holds every index, because Elasticsearch has no databases.
pub const CLUSTER: &str = "cluster";

const READ_ONLY: CoreError =
    CoreError::Unsupported("Elasticsearch connections can only browse and search");

/// Elasticsearch REST API provider.
pub struct ElasticsearchProvider {
    id: Uuid,
    read_only: bool,
    target: Target,
}

#[derive(Deserialize)]
struct ResolvedNames {
    #[serde(default)]
    indices: Vec<ResolvedName>,
    #[serde(default)]
    aliases: Vec<ResolvedName>,
    #[serde(default)]
    data_streams: Vec<ResolvedName>,
}

#[derive(Deserialize)]
struct ResolvedName {
    name: String,
}

impl ElasticsearchProvider {
    fn get(&self, path: &str) -> RequestBuilder {
        self.target
            .client
            .get(format!("{}{path}", self.target.base_url))
    }

    async fn send(&self, request: RequestBuilder) -> CoreResult<(StatusCode, String)> {
        let response = self
            .target
            .credentials
            .apply(request)
            .send()
            .await
            .map_err(map_transport_error)?;
        let status = response.status();
        let body = response.text().await.map_err(map_transport_error)?;
        Ok((status, body))
    }

    async fn send_ok(&self, request: RequestBuilder) -> CoreResult<String> {
        let (status, body) = self.send(request).await?;
        if status.is_success() {
            Ok(body)
        } else {
            Err(map_response_error(status, &body, &self.target.credentials))
        }
    }
}

#[async_trait]
impl ConnectionProvider for ElasticsearchProvider {
    fn id(&self) -> Uuid {
        self.id
    }

    fn kind(&self) -> ServiceKind {
        ServiceKind::Elasticsearch
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    async fn test_connection(&self) -> CoreResult<()> {
        let (status, body) = self.send(self.get("/")).await?;
        // A key limited to some indices may search them without seeing cluster information.
        if is_missing_privilege(status, &body) {
            return Ok(());
        }
        if !status.is_success() {
            return Err(map_response_error(status, &body, &self.target.credentials));
        }
        let answers_like_elasticsearch = serde_json::from_str::<Value>(&body)
            .is_ok_and(|body| body["version"]["number"].is_string());
        if answers_like_elasticsearch {
            Ok(())
        } else {
            Err(CoreError::Provider(
                "the server did not answer like Elasticsearch; check the host and port".to_string(),
            ))
        }
    }

    async fn disconnect(&self) -> CoreResult<()> {
        Ok(())
    }

    fn as_document(self: Arc<Self>) -> Option<Arc<dyn DocumentProvider>> {
        Some(self)
    }
}

#[async_trait]
impl DocumentProvider for ElasticsearchProvider {
    async fn list_databases(&self) -> CoreResult<Vec<String>> {
        Ok(vec![CLUSTER.to_string()])
    }

    async fn list_collections(&self, _database: &str) -> CoreResult<Vec<CollectionRef>> {
        let body = self
            .send_ok(self.get("/_resolve/index/*?expand_wildcards=open"))
            .await?;
        let names: ResolvedNames = serde_json::from_str(&body)
            .map_err(|error| unexpected_response("index list", &error))?;
        let mut collections: Vec<CollectionRef> = [
            (names.indices, CollectionType::Collection),
            (names.aliases, CollectionType::Other("alias".to_string())),
            (
                names.data_streams,
                CollectionType::Other("data stream".to_string()),
            ),
        ]
        .into_iter()
        .flat_map(|(names, collection_type)| {
            names.into_iter().map(move |name| CollectionRef {
                name: name.name,
                collection_type: collection_type.clone(),
                doc_count_estimate: None,
            })
        })
        .collect();
        collections.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(collections)
    }

    async fn list_indexes(
        &self,
        _database: &str,
        _collection: &str,
    ) -> CoreResult<Vec<CollectionIndexInfo>> {
        // Elasticsearch indexes every mapped field; there are no secondary indexes to list.
        Ok(Vec::new())
    }

    async fn find_documents(&self, request: DocumentFindRequest) -> CoreResult<DocumentPage> {
        if !names_one_index(&request.collection) {
            return Err(CoreError::Query("choose an index to search".to_string()));
        }
        // Without this option, results from unavailable shards would be left out silently.
        let url = format!(
            "{}/{}/_search?allow_partial_search_results=false",
            self.target.base_url,
            encode_segment(&request.collection)
        );
        let search = self
            .target
            .client
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .timeout(request.timeout)
            .body(search::body(&request)?);
        let response = self.send_ok(search);
        // Elasticsearch stops a search when its connection closes, so dropping it is enough.
        let body = match &request.cancel {
            Some(cancel) => until_cancelled(cancel.cancelled(), response).await?,
            None => response.await?,
        };
        search::page(&body, request.limit)
    }

    async fn aggregate(&self, _request: DocumentAggregateRequest) -> CoreResult<DocumentPage> {
        Err(CoreError::Unsupported(
            "aggregation pipelines are a MongoDB feature",
        ))
    }

    async fn insert_document(
        &self,
        _database: &str,
        _collection: &str,
        _doc_json: &str,
    ) -> CoreResult<String> {
        Err(READ_ONLY)
    }

    async fn replace_document(
        &self,
        _database: &str,
        _collection: &str,
        _id_ejson: &str,
        _doc_json: &str,
    ) -> CoreResult<()> {
        Err(READ_ONLY)
    }

    async fn delete_document(
        &self,
        _database: &str,
        _collection: &str,
        _id_ejson: &str,
    ) -> CoreResult<bool> {
        Err(READ_ONLY)
    }
}

/// Whether `name` is one index, alias or data stream.
///
/// An empty name, `_all`, a wildcard or a list searches several indices, and URL normalization
/// removes `.` and `..` from the path, which searches the whole cluster.
fn names_one_index(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.starts_with('_') && !name.contains(['*', ','])
}

async fn until_cancelled<T>(
    cancelled: impl Future<Output = ()>,
    operation: impl Future<Output = CoreResult<T>>,
) -> CoreResult<T> {
    tokio::select! {
        biased;
        () = cancelled => Err(CoreError::Cancelled),
        result = operation => result,
    }
}

/// Creates [`ElasticsearchProvider`] instances for Elasticsearch profiles.
#[derive(Debug, Default, Clone, Copy)]
pub struct ElasticsearchFactory;

#[async_trait]
impl ProviderFactory for ElasticsearchFactory {
    fn kind(&self) -> ServiceKind {
        ServiceKind::Elasticsearch
    }

    fn supports(&self, profile: &ConnectionProfile) -> bool {
        profile.kind == ServiceKind::Elasticsearch
            && matches!(
                profile.auth,
                AuthMethod::Credentials { .. } | AuthMethod::ApiToken { .. }
            )
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secrets: Arc<dyn SecretStore>,
    ) -> CoreResult<Arc<dyn ConnectionProvider>> {
        Ok(Arc::new(ElasticsearchProvider {
            id: profile.id,
            read_only: profile.read_only,
            target: Target::from_profile(profile, secrets.as_ref())?,
        }))
    }
}
