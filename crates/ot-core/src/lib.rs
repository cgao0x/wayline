//! Core domain models, unified errors, SQLite WAL storage, and EventBus for OpenTruth.

pub mod db;
pub mod error;
pub mod events;
pub mod models;

pub use db::{Database, ServerTelemetryExtra};
pub use error::{AppError, AppResult};
pub use events::{BusEvent, EventBus};
