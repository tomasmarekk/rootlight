//! Shared scalar lexical identities for ECMAScript source.

#![forbid(unsafe_code)]

mod identifier;
mod string_literal;

pub use identifier::canonical_ecmascript_identifier;
pub use string_literal::{decode_ecmascript_string_literal, decode_ecmascript_string_literal_into};
