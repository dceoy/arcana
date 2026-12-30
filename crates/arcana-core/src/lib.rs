//! Contracts shared by `arcana-edge` and `arcana-agent`. No I/O, no async runtime.

pub mod auth;
pub mod config;
pub mod dlq;
pub mod edge_config;
pub mod envelope;
pub mod headers;
pub mod json;
pub mod reason;
pub mod retry;
pub mod time;
