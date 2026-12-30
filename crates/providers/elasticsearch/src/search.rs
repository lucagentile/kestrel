//! Search request bodies and response parsing.

use kestrel_core::{CoreError, CoreResult, DocumentFindRequest, DocumentPage, DocumentRow};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::error::unexpected_response;

/// Largest `from + size` that Elasticsearch accepts by default.
pub const RESULT_WINDOW: u64 = 10_000;

/// Builds the search body for one page.
///
/// One extra document is requested to learn whether another page exists. The user's JSON is
/// checked but inserted as written, because parsing it into a map could reorder the sort fields.
pub fn body(request: &DocumentFindRequest) -> CoreResult<String> {
    if request.skip >= RESULT_WINDOW {
        return Err(CoreError::Query(format!(
            "Elasticsearch returns only the first {RESULT_WINDOW} results; narrow the filter to \
             see others"
        )));
    }
    let size = (u64::from(request.limit) + 1).min(RESULT_WINDOW - request.skip);
    let mut body = format!(r#"{{"from":{},"size":{size}"#, request.skip);
    for (field, label, input) in [
        ("query", "Filter", &request.filter),
        ("sort", "Sort", &request.sort),
        ("_source", "Projection", &request.projection),
    ] {
        if let Some(json) = user_json(label, input.as_deref())? {
            body.push_str(&format!(r#","{field}":{json}"#));
        }
    }
    body.push('}');
    Ok(body)
}

/// Checks user input and returns it, or `None` when it is empty or `{}`.
fn user_json<'a>(label: &str, input: Option<&'a str>) -> CoreResult<Option<&'a str>> {
    let Some(input) = input.map(str::trim).filter(|input| !input.is_empty()) else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(input)
        .map_err(|error| CoreError::Query(format!("{label} is not valid JSON: {error}")))?;
    let is_empty = value.as_object().is_some_and(Map::is_empty);
    Ok((!is_empty).then_some(input))
}

#[derive(Deserialize)]
struct SearchResponse {
    took: u64,
    #[serde(default)]
    timed_out: bool,
    hits: Hits,
}

#[derive(Deserialize)]
struct Hits {
    total: Option<Total>,
    hits: Vec<Hit>,
}

#[derive(Deserialize)]
struct Total {
    value: u64,
    relation: String,
}

#[derive(Deserialize)]
struct Hit {
    #[serde(rename = "_index")]
    index: String,
    #[serde(rename = "_id")]
    id: String,
    #[serde(rename = "_source", default)]
    source: Map<String, Value>,
}

/// Parses one page of at most `limit` documents.
pub fn page(response: &str, limit: u32) -> CoreResult<DocumentPage> {
    let response: SearchResponse =
        serde_json::from_str(response).map_err(|error| unexpected_response("search", &error))?;
    if response.timed_out {
        return Err(CoreError::Timeout);
    }
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let has_more = response.hits.hits.len() > limit;
    let documents = response
        .hits
        .hits
        .into_iter()
        .take(limit)
        .map(document)
        .collect();
    let total = response.hits.total;
    Ok(DocumentPage {
        documents,
        has_more,
        total_is_estimate: total.as_ref().is_some_and(|total| total.relation != "eq"),
        total: total.map(|total| total.value),
        elapsed_ms: response.took,
    })
}

/// The hit's own `_id` and `_index` win over fields of the same name inside the document, which
/// Elasticsearch accepts when an index has mappings disabled.
fn document(hit: Hit) -> DocumentRow {
    let id = Value::String(hit.id);
    let mut fields = hit.source;
    fields.insert("_id".to_string(), id.clone());
    fields.insert("_index".to_string(), Value::String(hit.index));
    let json = Value::Object(fields).to_string();
    DocumentRow {
        canonical: json.clone(),
        relaxed: json,
        id: Some(id.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn request(skip: u64, limit: u32) -> DocumentFindRequest {
        DocumentFindRequest {
            database: "cluster".to_string(),
            collection: "orders".to_string(),
            filter: None,
            sort: None,
            projection: None,
            limit,
            skip,
            timeout: Duration::from_secs(1),
            cancel: None,
            read_only: true,
        }
    }

    #[test]
    fn empty_inputs_search_everything() {
        let mut request = request(50, 50);
        request.filter = Some(" {} ".to_string());
        assert_eq!(body(&request).unwrap(), r#"{"from":50,"size":51}"#);
    }

    #[test]
    fn sort_fields_keep_the_order_the_user_wrote() {
        let mut request = request(0, 25);
        request.filter = Some(r#"{"term":{"status":"paid"}}"#.to_string());
        request.sort = Some(r#"{"total":"desc","created":"asc"}"#.to_string());
        request.projection = Some(r#"{"includes":["total"]}"#.to_string());
        assert_eq!(
            body(&request).unwrap(),
            r#"{"from":0,"size":26,"query":{"term":{"status":"paid"}},"sort":{"total":"desc","created":"asc"},"_source":{"includes":["total"]}}"#
        );
    }

    #[test]
    fn input_cannot_add_fields_to_the_request() {
        let mut request = request(0, 25);
        request.filter = Some(r#"{"match_all":{}},"size":9999"#.to_string());
        assert!(matches!(body(&request), Err(CoreError::Query(_))));
    }

    #[test]
    fn paging_stops_at_the_result_window() {
        assert!(body(&request(9_950, 50)).unwrap().contains(r#""size":50"#));
        assert!(body(&request(9_900, 50)).unwrap().contains(r#""size":51"#));
        let error = body(&request(10_000, 50)).unwrap_err();
        assert!(error.to_string().contains("10000"), "{error}");
    }

    #[test]
    fn a_page_reports_more_results_and_estimated_totals() {
        let response = r#"{"took":7,"hits":{"total":{"value":10000,"relation":"gte"},"hits":[
            {"_index":"orders-1","_id":"a","_source":{"total":3}},
            {"_index":"orders-1","_id":"b"}]}}"#;
        let first = page(response, 1).unwrap();
        assert!(first.has_more);
        assert_eq!((first.total, first.total_is_estimate), (Some(10_000), true));
        assert_eq!(first.elapsed_ms, 7);
        assert_eq!(first.documents.len(), 1);
        assert_eq!(first.documents[0].id.as_deref(), Some(r#""a""#));
        let json: Value = serde_json::from_str(&first.documents[0].relaxed).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"_id": "a", "_index": "orders-1", "total": 3})
        );
        assert!(!page(response, 2).unwrap().has_more);
    }

    #[test]
    fn the_hit_identity_wins_over_fields_of_the_document() {
        let response = r#"{"took":1,"hits":{"hits":[{"_index":"real","_id":"1",
            "_source":{"_id":"fake","_index":"fake"}}]}}"#;
        let json = &page(response, 5).unwrap().documents[0].relaxed;
        assert_eq!(json, r#"{"_id":"1","_index":"real"}"#);
    }

    #[test]
    fn a_search_that_the_server_cut_short_is_not_an_empty_result() {
        let response = r#"{"took":3,"timed_out":true,"hits":{"hits":[]}}"#;
        assert!(matches!(page(response, 5), Err(CoreError::Timeout)));
    }
}
