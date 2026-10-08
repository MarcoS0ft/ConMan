#![forbid(unsafe_code)]

pub(crate) mod assets;
pub mod auth;
pub mod config;
pub mod destination_policy;
pub(crate) mod http;
pub mod runtime;
pub(crate) mod session_registry;
pub(crate) mod wire_mapping;

// Reviewed private codec foundation; the WSS consumer is a later integration.
#[allow(dead_code)]
mod streaming;

pub(crate) mod application_bridge;
