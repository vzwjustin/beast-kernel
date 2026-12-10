//! `beast ask`: one request to the configured model, with no tools and no
//! session. It is the path that carries images and a JSON schema, which the
//! agent loop does not.

use std::path::PathBuf;
use std::time::Duration;

use beast_kernel::{
    authorize, redact, resolve_in_workspace, AuthRequest, BeastError, Capability, Decision,
    Message, Result, Role,
};
use beast_provider::{
    generate_structured, GenerateRequest, ImagePart, ModelProvider, ResponseSchema,
};
use serde_json::{json, Value};

use crate::engine::{build_provider, model_card, output_limit, read_api_key};
use crate::App;

/// What `ask` is asked to send.
#[derive(Clone, Debug, Default)]
pub struct AskRequest {
    pub prompt: String,
    /// Image files inside the workspace. Each is read through the path jail
    /// and the read policy, and sent only when the model's card declares vision.
    pub images: Vec<PathBuf>,
    /// A JSON Schema the reply must match, and the name the provider is told.
    pub schema: Option<(String, Value)>,
    /// Ask for the provider's strict schema mode where it has one.
    pub strict: bool,
}

impl App {
    /// Send one request to the configured provider and model.
    ///
    /// The request is checked against the model's card before anything is
    /// sent: an image for a card that does not declare vision is refused, and
    /// so is a prompt that cannot fit the card's context window. A schema is
    /// applied through the provider's native mechanism when the card declares
    /// one and through an instruction in the system text otherwise; the reply
    /// is checked against it and repaired once through the same provider.
    /// Nothing is recorded in a session.
    pub async fn ask(&self, request: AskRequest) -> Result<Value> {
        if request.prompt.trim().is_empty() {
            return Err(BeastError::Invalid("ask needs a prompt".into()));
        }
        if self.config.provider == "mock" {
            return Err(BeastError::Invalid(
                "provider mock has no model to ask; set a provider and model".into(),
            ));
        }
        let workspace = PathBuf::from(&self.config.workspace);
        let policy = self.config.policy_for(&workspace);
        let images = load_images(&workspace, &policy, &request.images)?;
        let schema = match request.schema {
            Some((name, schema)) => {
                let mut schema = ResponseSchema::new(&name, schema);
                schema.strict = request.strict;
                schema.check().map_err(BeastError::Invalid)?;
                Some(schema)
            }
            None => None,
        };

        let card = model_card(&self.config)?;
        if let Some(adapter) = card.as_ref().and_then(|card| card.adapter) {
            if beast_provider::subscription_spec(&self.config.provider).is_some() {
                return Err(BeastError::Invalid(format!(
                    "provider {} is an official CLI that is driven through text; the card for {} names the {} adapter, which needs a provider name that is not a CLI id, such as google",
                    self.config.provider,
                    self.config.model,
                    adapter.label()
                )));
            }
        }
        let provider = build_provider(&self.config, &workspace, None, card.as_ref());
        let max_output_tokens = output_limit(self.config.max_output_tokens, card.as_ref());
        let generate = GenerateRequest {
            model: self.config.model.clone(),
            messages: vec![Message::text(Role::User, request.prompt.clone())],
            api_key: read_api_key(&self.config),
            timeout: Duration::from_secs(30 + u64::from(max_output_tokens) / 40),
            max_output_tokens,
            capabilities: card.as_ref().map(beast_provider::ModelCard::capabilities),
            response_schema: schema.clone(),
            images,
            ..GenerateRequest::default()
        };

        let adapter = card
            .as_ref()
            .and_then(|card| card.adapter)
            .unwrap_or_else(|| beast_provider::AdapterKind::for_provider(&self.config.provider));
        let base = json!({
            "provider": self.config.provider,
            "model": self.config.model,
            "adapter": adapter.label(),
            "card": card.is_some(),
        });
        let provider: &dyn ModelProvider = provider.as_ref();
        let mut out = base;
        if schema.is_some() {
            let reply = generate_structured(provider, generate).await?;
            let text = serde_json::to_string_pretty(&reply.value).unwrap_or_default();
            out["text"] = json!(redact(&text));
            out["structured"] = json!(true);
            out["valid"] = json!(true);
            out["repaired"] = json!(reply.repaired);
            out["mode"] = json!(reply.mode);
            out["notes"] = json!(reply.notes);
            out["usage"] = usage_json(&reply.usage);
        } else {
            let response = provider.generate(generate).await?;
            out["text"] = json!(redact(&response.message.plain_text()));
            out["structured"] = json!(false);
            out["notes"] = json!(notes_of(&response.events));
            out["usage"] = usage_json(&response.usage);
        }
        Ok(out)
    }
}

/// Read image files from inside `workspace`: the jail resolves each path and
/// the policy decides whether it may be read. Shared by `ask` and the run loop.
pub(crate) fn load_images(
    workspace: &std::path::Path,
    policy: &beast_kernel::Policy,
    paths: &[PathBuf],
) -> Result<Vec<ImagePart>> {
    let mut images = Vec::new();
    for path in paths {
        let full = resolve_in_workspace(workspace, path).map_err(BeastError::PermissionDenied)?;
        let decision = authorize(
            policy,
            &AuthRequest {
                capability: Capability::ReadFile,
                path: Some(full),
                detail: format!("image {}", path.display()),
            },
        );
        if let Decision::Deny { reason } = decision {
            return Err(BeastError::PermissionDenied(reason));
        }
        images.push(ImagePart::from_workspace_file(workspace, path)?);
    }
    Ok(images)
}

/// The adaptations the adapter made, from its event list.
fn notes_of(events: &[String]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| event.strip_prefix(beast_provider::NEGOTIATION_EVENT_PREFIX))
        .map(str::to_string)
        .collect()
}

fn usage_json(usage: &beast_provider::TokenUsage) -> Value {
    json!({
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "cached_tokens": usage.cached_tokens,
    })
}
