//! What the daemon knows about processes: identity, the process table, and the facts kept
//! across scans (idle, origin).

#![deny(unsafe_code)]

mod idle;
pub mod origin;
mod store;
pub mod table;

pub use crate::platform::ProcKey;
pub use origin::OriginKind;
pub use store::{FactStore, FactView, OriginFacts, ProcFacts};
