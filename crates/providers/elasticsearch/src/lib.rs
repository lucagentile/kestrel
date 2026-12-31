//! Elasticsearch provider for Kestrel.
//!
//! Indices are browsed through [`kestrel_core::DocumentProvider`]: an index, alias or data stream
//! is a collection, and a search hit is a document. The provider only reads. Every write method
//! returns an error before any network I/O, whatever the profile's `read_only` flag says.
//!
//! - [`target`] resolves the endpoint, the sign-in method and the TLS mode of a profile.
//! - [`search`] builds search requests and parses their responses.
//! - [`error`] turns HTTP failures into messages that carry the server's reason.
//! - [`provider`] implements the connection and document capabilities.

pub mod error;
pub mod provider;
pub mod search;
pub mod target;

#[cfg(test)]
mod request_tests;

pub use provider::{CLUSTER, ElasticsearchFactory, ElasticsearchProvider};
