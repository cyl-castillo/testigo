//! The Testigo protocol (SPEC.md): the event ledger and proof-packet
//! verification.
//!
//! ```no_run
//! use testigo_core::ledger::{Ledger, NewEvent};
//! use testigo_core::{json, packet};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let ledger = Ledger::for_project(".")?;
//! let payload = r#"{"prompt":"fix the login"}"#.parse()?;
//! ledger.append(|locked| {
//!     vec![NewEvent {
//!         case_id: locked.case_for("terminal-1"),
//!         kind: "prompt".into(),
//!         term_id: Some("terminal-1".into()),
//!         actor: "human".into(),
//!         payload,
//!         ..NewEvent::default()
//!     }]
//! })?;
//! assert_eq!(ledger.read()?.verify().broken_at_seq, None);
//!
//! let packet = std::fs::read_to_string("case.proofpack.json")?;
//! let verified = packet::verify(&json::parse(&packet)?)?;
//! println!("signed by {}", verified.key_id);
//! # Ok(())
//! # }
//! ```

pub mod json;
pub mod ledger;
mod line;
mod lock;
pub mod packet;
mod project;
