#![forbid(unsafe_code)]

pub(crate) mod assets;
pub mod auth;
pub mod config;
pub mod destination_policy;
pub(crate) mod http;
pub mod runtime;
pub(crate) mod session_registry;
pub(crate) mod wire_mapping;

mod clipboard_transfer;
mod secret_upload;
mod streaming;

pub(crate) mod application_bridge;
