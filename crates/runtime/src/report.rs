//! Read-only reports over stored sessions. Nothing here calls a model.

use std::path::Path;

use beast_kernel::{
    delegation_ceiling, infer_profile, sha256_hex, BeastError, ExecutionProfile, Message, Result,
    Role,
};
use beast_provider::{builtin_registry, route, RouteRequest};
use serde_json::{json, Value};

use crate::engine::{mandatory_lines, rebuild_transcript, visible_tool_names};
use crate::App;

impl App {
    /// Token and cost figures of a session, with each number labeled as an
    /// estimate or as reported by the provider.
    pub fn token_report(&self, session_id: &str) -> Result<Value> {
        self.store.session(session_id)?;
        let usage = rebuild_transcript(&self.store.events(session_id)?)?.usage;
        let saved = usage.filter_bytes_in.saturating_sub(usage.filter_bytes_out);
        Ok(json!({
            "session_id": session_id,
            "requests": usage.requests,
            "tool_calls": usage.tool_calls,
            "estimated": {
                "input_tokens": usage.input_tokens_estimate,
                "output_tokens": usage.output_tokens_estimate,
                "cost_micros": usage.estimated_cost_micros,
                "method": "(chars + 3) / 4 and the model card price; not a tokenizer or an invoice",
            },
            "provider_reported": {
                "input_tokens": usage.actual_input_tokens,
                "output_tokens": usage.actual_output_tokens,
                "cached_tokens": usage.cached_tokens,
                "cost_micros": usage.actual_cost_micros,
            },
            "shell_filter": {
                "bytes_in": usage.filter_bytes_in,
                "bytes_out": usage.filter_bytes_out,
                "bytes_removed": saved,
                "note": "bytes of shell output only, as of the last model response; not total inference savings",
            },
        }))
    }

    /// The stored certificate of a session with the checks a reader can repeat:
    /// the event hash chain, the certificate hash, and whether the certificate
    /// still points at the last event.
    pub fn inspect(&self, session_id: &str) -> Result<Value> {
        let session = self.store.session(session_id)?;
        let task = self.store.task_for_session(session_id)?;
        let chain = self.store.verify_chain(session_id);
        let events = self.store.events(session_id)?;
        let head = events.last().map(|event| event.hash.clone()).unwrap_or_default();
        let certificate = self.store.certificate(&task.id)?;
        let certificate_report = certificate.map(|certificate| {
            let mut unsigned = certificate.clone();
            unsigned.certificate_hash = String::new();
            let recomputed = sha256_hex(&serde_json::to_vec(&unsigned).unwrap_or_default());
            json!({
                "hash_matches_body": recomputed == certificate.certificate_hash,
                // False when events were appended after this certificate was written.
                "covers_last_event": head == certificate.event_head,
                "body": certificate,
            })
        });
        Ok(json!({
            "session": session,
            "task": task,
            "event_chain": match chain {
                Ok(()) => json!({"intact": true, "events": events.len(), "head": head}),
                Err(error) => json!({"intact": false, "error": error.to_string()}),
            },
            "event_counts": self.store.event_kind_counts(session_id)?
                .into_iter()
                .map(|(kind, count)| json!({"kind": kind, "count": count}))
                .collect::<Vec<_>>(),
            "certificate": certificate_report,
        }))
    }

    /// Two sessions side by side, with the fields that differ named.
    pub fn compare(&self, left: &str, right: &str) -> Result<Value> {
        let side = |id: &str| -> Result<Value> {
            let session = self.store.session(id)?;
            let task = self.store.task_for_session(id)?;
            let certificate = self.store.certificate(&task.id)?;
            let usage =
                rebuild_transcript(&self.store.events(id)?).map(|recorded| recorded.usage).ok();
            let mut files =
                certificate.as_ref().map(|item| item.files_modified.clone()).unwrap_or_default();
            files.sort();
            files.dedup();
            Ok(json!({
                "session_id": id,
                "objective": task.objective,
                "status": session.status,
                "model": session.model,
                "provider": session.provider,
                "verdict": certificate.as_ref().map(|item| item.verdict.to_string()),
                "failed_checks": certificate.as_ref().map(|item| item
                    .verification
                    .iter()
                    .filter(|check| check.status != beast_kernel::CheckStatus::Satisfied)
                    .map(|check| format!("{}: {:?}", check.id, check.status))
                    .collect::<Vec<_>>()),
                "new_failures": certificate.as_ref().map(|item| item.new_failures.clone()),
                "files_modified": files,
                "requests": usage.as_ref().map(|item| item.requests),
                "tool_calls": usage.as_ref().map(|item| item.tool_calls),
                "estimated_cost_micros": usage.as_ref().map(|item| item.estimated_cost_micros),
            }))
        };
        let (left, right) = (side(left)?, side(right)?);
        let differing = left
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(key, value)| *key != "session_id" && right.get(key.as_str()) != Some(value))
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        Ok(json!({"left": left, "right": right, "differing_fields": differing}))
    }

    /// What the next request of a session would drop under the configured
    /// transcript budget. Nothing is written.
    pub fn compaction_preview(&self, session_id: &str) -> Result<Value> {
        let task = self.store.task_for_session(session_id)?;
        let mut transcript = vec![
            Message::text(Role::System, String::new()),
            Message::text(Role::User, task.objective),
        ];
        transcript.extend(rebuild_transcript(&self.store.events(session_id)?)?.messages);
        let mandatory = mandatory_lines(&self.store, session_id)?;
        let budget = self.config.transcript_token_budget;
        let tokens: u32 =
            transcript.iter().map(beast_context::message_tokens).fold(0, u32::saturating_add);
        let compaction = beast_context::compact_transcript(&transcript, &mandatory, budget);
        Ok(json!({
            "session_id": session_id,
            "transcript_token_budget": budget,
            "messages": transcript.len(),
            "estimated_tokens": tokens,
            "would_compact": compaction.is_some(),
            "dropped_messages": compaction.as_ref().map_or(0, |item| item.dropped_messages),
            "estimated_tokens_after": compaction.as_ref().map_or(tokens, |item| item.tokens_after),
            "mandatory_kept_verbatim": mandatory,
        }))
    }

    /// Skills under `.beast/skills` and the capabilities the workspace policy
    /// would grant each one. A missing directory is an empty list.
    pub fn skills(&self, workspace: &Path) -> Result<Value> {
        let dir = workspace.join(".beast/skills");
        if !dir.is_dir() {
            return Ok(json!([]));
        }
        let policy = self.config.policy_for(workspace);
        let skills = beast_context::load_skills(&dir).map_err(BeastError::Invalid)?;
        Ok(skills
            .iter()
            .map(|skill| {
                let granted = beast_context::grant_skill(skill, &policy);
                json!({
                    "name": skill.name,
                    "requested": skill.requested,
                    "granted": granted,
                    "denied": skill
                        .requested
                        .iter()
                        .filter(|capability| !granted.contains(capability))
                        .collect::<Vec<_>>(),
                })
            })
            .collect())
    }

    /// How a task would be run, decided without calling a model or creating a session.
    pub fn plan(
        &self,
        task: &str,
        profile: Option<ExecutionProfile>,
        contract: Option<&beast_verify::Contract>,
    ) -> Result<Value> {
        let profile = infer_profile(task, profile.or(self.config.profile.clone()));
        let mut budget = self.config.budget.clone();
        budget.max_delegations = delegation_ceiling(&profile, &budget);
        let decision = route(
            &builtin_registry(),
            &RouteRequest {
                profile: profile.clone(),
                needs_tools: true,
                estimated_tokens: beast_kernel::estimate_tokens(task).saturating_add(512),
                stats: std::collections::HashMap::new(),
                allow_parallel_premium: false,
            },
        );
        Ok(json!({
            "task": beast_kernel::redact(task),
            "profile": profile,
            "tools": visible_tool_names(&profile),
            "budget": budget,
            "transcript_token_budget": self.config.transcript_token_budget,
            "configured_model": {"provider": self.config.provider, "model": self.config.model},
            "router_suggestion": match decision {
                Ok(decision) => json!(decision),
                Err(error) => json!({"error": error}),
            },
            "verification": match contract {
                Some(contract) => json!({
                    "contract": contract.id,
                    "protect_tests": contract.protect_tests,
                    "requirements": contract.requirements,
                }),
                None => json!({
                    "contract": null,
                    "note": "no contract: the task can end Incomplete at best, never Verified",
                }),
            },
        }))
    }
}
