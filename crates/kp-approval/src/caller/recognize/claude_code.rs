//! Claude Code: an agent that runs git and gpg on the person's behalf.

use super::Recognizer;

/// The `claude` command.
pub(in crate::caller) struct ClaudeCode;

impl Recognizer for ClaudeCode {
    fn programs(&self) -> &'static [&'static str] {
        &["claude"]
    }

    fn product_name(&self) -> &'static str {
        "Claude Code"
    }

    fn is_tool(&self) -> bool {
        false
    }
}
