use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    Text {
        text: String,
    },
    ToolCall {
        id: String,
        name: String,
        arguments: serde_json::Value,
    },
    ToolResult {
        id: String,
        name: String,
        output: String,
        is_error: bool,
    },
    /// A reasoning block from a model that thinks before it answers. It is kept
    /// so a later request can send it back exactly as received: the Messages
    /// API rejects a tool turn whose thinking block was changed or left out.
    /// Nothing may edit it, redaction included. `thinking` is empty when the
    /// API was asked to omit the text.
    Thinking {
        thinking: String,
        signature: String,
    },
    /// A thinking block the API returns encrypted. Opaque; pass it back as is.
    RedactedThinking {
        data: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub blocks: Vec<ContentBlock>,
}

impl Message {
    #[must_use]
    pub fn text(role: Role, text: impl Into<String>) -> Self {
        Self { role, blocks: vec![ContentBlock::Text { text: text.into() }] }
    }

    #[must_use]
    pub fn plain_text(&self) -> String {
        self.blocks
            .iter()
            .filter_map(|block| match block {
                ContentBlock::Text { text } | ContentBlock::ToolResult { output: text, .. } => {
                    Some(text.as_str())
                }
                ContentBlock::ToolCall { .. }
                | ContentBlock::Thinking { .. }
                | ContentBlock::RedactedThinking { .. } => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[must_use]
    pub fn tool_calls(&self) -> Vec<ToolCallRef<'_>> {
        self.blocks
            .iter()
            .filter_map(|block| match block {
                ContentBlock::ToolCall { id, name, arguments } => {
                    Some(ToolCallRef { id, name, arguments })
                }
                _ => None,
            })
            .collect()
    }
}

pub struct ToolCallRef<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub arguments: &'a serde_json::Value,
}

/// Rough token estimate. This is not a provider tokenizer.
/// Callers must label the number as an estimate unless a provider reported usage.
#[must_use]
pub fn estimate_tokens(text: &str) -> u32 {
    let chars = text.chars().count();
    u32::try_from(chars.div_ceil(4)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::{estimate_tokens, ContentBlock, Message, Role};

    #[test]
    fn estimate_is_about_a_quarter_of_chars() {
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens(""), 0);
        assert!(estimate_tokens("hello beast") > 0);
    }

    #[test]
    fn plain_text_skips_tool_call_names() {
        let message = Message {
            role: Role::Assistant,
            blocks: vec![
                ContentBlock::Text { text: "working".into() },
                ContentBlock::ToolCall {
                    id: "1".into(),
                    name: "read_file".into(),
                    arguments: serde_json::json!({}),
                },
            ],
        };
        assert_eq!(message.plain_text(), "working");
        assert_eq!(message.tool_calls().len(), 1);
    }
}
