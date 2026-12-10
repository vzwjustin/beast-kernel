//! Read-only reports over stored sessions. Nothing here calls a model.

use std::path::Path;

use beast_kernel::{
    delegation_ceiling, infer_profile, sha256_hex, BeastError, ExecutionProfile, Message, Result,
    Role,
};
use beast_provider::{
    card_ignoring_unverified_snapshot, load_registry, require_provider, require_window,
    route_named, route_nonzero_window, route_under_ceiling, ModelStat, RouteRequest,
};
use serde_json::{json, Value};

use crate::engine::{
    context_components, mandatory_lines, model_card, rebuild_transcript, transcript_budget,
    visible_tool_names,
};
use crate::{App, BeastConfig};
use beast_store::Store;

/// The built-in model cards with the workspace's `.beast/models.toml` laid over
/// them. The run loop and the reports read the same list.
pub(crate) fn workspace_registry(workspace: &Path) -> Result<Vec<beast_provider::ModelCard>> {
    let path = workspace.join(".beast/models.toml");
    let overlay = match std::fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let invalid = |error: String| BeastError::Invalid(format!(".beast/models.toml: {error}"));
    let cards = load_registry(overlay.as_deref()).map_err(invalid)?;
    for card in &cards {
        require_provider(card).map_err(|error| invalid(format!("model {}: {error}", card.id)))?;
    }
    Ok(cards)
}

impl App {
    /// Token and cost figures of a session, with each number labeled as an
    /// estimate or as reported by the provider.
    pub fn token_report(&self, session_id: &str) -> Result<Value> {
        self.store.session(session_id)?;
        let events = self.store.events(session_id)?;
        let usage = rebuild_transcript(&events)?.usage;
        // A request that starts with every message of the one before it can be
        // served from a provider's prompt cache; one that does not has had an
        // earlier message changed, removed or reordered (compaction, a new
        // system text, a model change). Only requests with a previous one in the
        // same leg are measured: a session's first request, and the first after
        // a resume, have none.
        let mut measured = 0u64;
        let mut broken = Vec::new();
        for event in events.iter().filter(|event| event.kind == "model_request") {
            let (Some(previous), Some(shared)) = (
                event.payload["previous_messages"].as_u64(),
                event.payload["shared_prefix_messages"].as_u64(),
            ) else {
                continue;
            };
            measured += 1;
            if shared < previous {
                broken.push(json!({
                    "event": event.id,
                    "previous_messages": previous,
                    "shared_prefix_messages": shared,
                    "messages": event.payload["messages"],
                }));
            }
        }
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
            "prompt_prefix": {
                "requests_measured": measured,
                "extended_the_previous_request": measured - broken.len() as u64,
                "changed_an_earlier_message": broken,
                "note": "compares the messages this program sends, as stored JSON; it does not know a provider's cache breakpoints, tokenization or time-to-live, so a request that extends the previous one may still miss a provider's cache. Compare with provider_reported.cached_tokens",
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
        let memories = self.store.memories(session_id, true)?;
        let active = beast_context::active_memories(&memories).len();
        // The session row and the task row are written separately.
        let task_status = self.store.task_status(&task.id)?;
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
            "status": {
                "session": session.status,
                "task": task_status,
                "agree": session.status == task_status,
            },
            "memory": {
                "recorded": memories.len(),
                "active": active,
                "invalidated": memories.len() - active,
            },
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

    /// Why a session ended the way it did, from its stored events and
    /// certificate: the events that stop or redirect a run, the checks the
    /// contract did not accept, and the last tool errors. Read-only; no model
    /// is asked, and each line is something the record shows.
    pub fn debug_report(&self, session_id: &str) -> Result<Value> {
        /// Event kinds that stop, redirect or limit a run, and what each means.
        const NOTABLE: &[(&str, &str)] = &[
            (
                "stagnation",
                "an identical tool call, six identical tool errors, or a file edited back to earlier content four times stopped the run",
            ),
            (
                "stagnation_warning",
                "the same tool error repeated, or a file went back to earlier content twice, and a note was added to the result",
            ),
            ("budget_exhausted", "a budget limit ended the run"),
            ("capability_denied", "the policy refused a tool call"),
            ("claim_conflict", "another session held a file this run tried to write"),
            ("delegation_denied", "a sub-agent was refused"),
            ("provider_failure", "the provider returned an error"),
            ("provider_failover", "another model of the same provider took over after a failure"),
            ("output_truncated", "the model reached its reply cap"),
            ("model_escalated", "the contract rejected the work and a stronger model continued"),
            ("escalation_stopped", "escalation ended"),
            ("session_resumed", "the session was resumed"),
            ("lesson_candidate", "a rejected run was fixed and a candidate lesson was recorded"),
        ];
        const CUT: usize = 300;
        let cut = |text: &str| -> String {
            let redacted = beast_kernel::redact(text);
            let mut head: String = redacted.chars().take(CUT).collect();
            if redacted.chars().count() > CUT {
                head.push_str("...");
            }
            head
        };
        let session = self.store.session(session_id)?;
        let task = self.store.task_for_session(session_id)?;
        let certificate = self.store.certificate(&task.id)?;
        let events = self.store.events(session_id)?;
        let mut notable = Vec::new();
        let mut errors = Vec::new();
        let mut error_counts = std::collections::BTreeMap::<String, u32>::new();
        for event in &events {
            if let Some((_, meaning)) = NOTABLE.iter().find(|(kind, _)| *kind == event.kind) {
                notable.push(json!({
                    "event": event.id,
                    "kind": event.kind,
                    "meaning": meaning,
                    "payload": cut(&event.payload.to_string()),
                }));
            }
            if event.kind == "tool_result" && event.payload["is_error"] == true {
                let name = event.payload["name"].as_str().unwrap_or("?").to_string();
                *error_counts.entry(name.clone()).or_default() += 1;
                errors.push(json!({
                    "event": event.id,
                    "tool": name,
                    "exit_code": event.payload["exit_code"],
                    "output": cut(event.payload["output"].as_str().unwrap_or("")),
                }));
            }
        }
        let skip = errors.len().saturating_sub(5);
        let last_errors: Vec<Value> = errors.into_iter().skip(skip).collect();
        let unmet: Vec<Value> = certificate
            .iter()
            .flat_map(|item| &item.verification)
            .filter(|check| check.status != beast_kernel::CheckStatus::Satisfied)
            .map(|check| {
                json!({"id": check.id, "status": format!("{:?}", check.status), "detail": cut(&check.detail)})
            })
            .collect();
        // A task-graph run: what it recorded before it started and how each task ended.
        let task_graph = events
            .iter()
            .any(|event| event.kind == "task_graph")
            .then(|| self.task_graph_status(session_id))
            .transpose()?
            .map(|report| {
                json!({
                    "tasks": report.tasks.iter().map(|task| json!({
                        "id": task.id,
                        "state": task.state,
                        "status": task.status,
                        "contract": task.contract,
                    })).collect::<Vec<_>>(),
                    "joined": report.joined,
                    "earlier_sessions_with_the_same_work": report.earlier,
                    "never_ran": report.stuck,
                    "complete": report.complete,
                })
            });
        Ok(json!({
            "session_id": session_id,
            "status": session.status,
            "model": session.model,
            "task_graph": task_graph,
            "objective": cut(&task.objective),
            "verdict": certificate.as_ref().map(|item| item.verdict.to_string()),
            "no_certificate": certificate.is_none(),
            "unmet_checks": unmet,
            "new_failures": certificate.as_ref().map(|item| item.new_failures.clone()).unwrap_or_default(),
            "notable_events": notable,
            "tool_errors_by_tool": error_counts,
            "last_tool_errors": last_errors,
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
        let budget = self.transcript_budget();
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
        // shortcut: one unsigned skill refuses the whole listing, because
        // `load_skills` reads the directory as one unit; split it per file
        // when skills are loaded into runs.
        if self.config.extensions.require_signature {
            for entry in std::fs::read_dir(&dir)?.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|extension| extension == "toml") {
                    crate::ext::enforce_signature(
                        workspace,
                        &path,
                        crate::ext::ManifestKind::Skills,
                        true,
                    )
                    .map_err(BeastError::PermissionDenied)?;
                }
            }
        }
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

    /// The built-in model cards with `.beast/models.toml` laid over them.
    ///
    /// A card in the file replaces the built-in card with the same id, and a
    /// new id is added. No file means the built-in registry.
    /// The transcript budget a run would compact to: the configured budget,
    /// lowered to fit the configured model's card. An unreadable overlay
    /// leaves the built-in card in charge, as it does in a run.
    #[must_use]
    pub fn transcript_budget(&self) -> u32 {
        let card = model_card(&self.config).unwrap_or_else(|_| {
            beast_provider::builtin_registry().into_iter().find(|card| card.id == self.config.model)
        });
        transcript_budget(self.config.transcript_token_budget, card.as_ref())
    }

    pub fn registry(&self) -> Result<Vec<beast_provider::ModelCard>> {
        workspace_registry(Path::new(&self.config.workspace))
    }

    /// Record `model` on a stored session.
    ///
    /// The id must be a registry card with a context window, because the
    /// transcript budget is meaningless without one.
    pub fn set_session_model(&self, session_id: &str, model: &str) -> Result<()> {
        let card = route_named(&self.registry()?, model).map_err(BeastError::Invalid)?;
        require_window(&card)
            .map_err(|error| BeastError::Invalid(format!("model {model}: {error}")))?;
        self.switch_model(session_id, model)
    }

    /// The context window known for every registry model.
    ///
    /// `catalog` is a `{"models":[{"id":..,"context_window":..}]}` body. A
    /// registry model the catalog does not name is listed with a window of
    /// zero. No row is a live limit.
    /// Catalog rows beside the window the router goes on using.
    ///
    /// `router_window` is the registry card's own window: a catalog row is
    /// offline, so it never replaces a card's value. It is null for a model
    /// the registry does not hold.
    pub fn limit_rows(&self, catalog: &str) -> Result<Vec<Value>> {
        let mut rows = beast_kernel::parse_limit_snapshot(catalog);
        if rows.is_empty() {
            return Err(BeastError::Invalid(
                "the file is not a catalog of the form {\"models\":[{\"id\":..,\"context_window\":..}]}"
                    .into(),
            ));
        }
        let cards = self.registry()?;
        for card in &cards {
            if !rows.iter().any(|row| row.model_id == card.id) {
                rows.push(beast_kernel::unprobed_limit(&card.id));
            }
        }
        Ok(rows
            .into_iter()
            .map(|row| {
                let window = u32::try_from(row.context_window).unwrap_or(u32::MAX);
                let routed = cards.iter().find(|card| card.id == row.model_id).map(|card| {
                    card_ignoring_unverified_snapshot(card, window, row.live()).context_window
                });
                json!({
                    "model_id": row.model_id,
                    "context_window": row.context_window,
                    "live": row.live(),
                    "router_window": routed,
                })
            })
            .collect())
    }

    /// Recorded attempts, successes, and mean latency for each registry model
    /// this store has seen a request for.
    pub fn route_stats(&self) -> Result<std::collections::HashMap<String, ModelStat>> {
        let mut stats = std::collections::HashMap::new();
        for card in self.registry()? {
            if let Ok(row) = self.store.model_stat(&card.id) {
                stats.insert(
                    card.id,
                    ModelStat {
                        attempts: row.attempts,
                        successes: row.successes,
                        avg_latency_ms: row.total_latency_ms / u64::from(row.attempts.max(1)),
                    },
                );
            }
        }
        Ok(stats)
    }

    /// Ask the router for a model, using this workspace's registry and the
    /// request outcomes recorded in its store.
    ///
    /// `max_input_micros_per_mtok` drops every card priced above it first.
    pub fn route_decision(
        &self,
        profile: ExecutionProfile,
        estimated_tokens: u32,
        max_input_micros_per_mtok: Option<u64>,
    ) -> Result<beast_provider::RouteDecision> {
        self.route_decision_requiring(
            profile,
            estimated_tokens,
            max_input_micros_per_mtok,
            beast_provider::RequiredCapabilities::default(),
        )
    }

    /// Like `route_decision`, for a request that also needs `required`: a card
    /// that does not declare one of them is excluded, and the decision says why.
    pub fn route_decision_requiring(
        &self,
        profile: ExecutionProfile,
        estimated_tokens: u32,
        max_input_micros_per_mtok: Option<u64>,
        required: beast_provider::RequiredCapabilities,
    ) -> Result<beast_provider::RouteDecision> {
        let mut registry = self.registry()?;
        if !self.config.allow_mock {
            registry.retain(|card| card.provider != "mock");
        }
        let request = RouteRequest {
            profile,
            needs_tools: true,
            estimated_tokens,
            stats: self.route_stats()?,
            allow_parallel_premium: false,
            required,
        };
        match max_input_micros_per_mtok {
            Some(ceiling) => route_under_ceiling(&registry, &request, ceiling),
            // A card with no context window cannot be budgeted, so it is never picked.
            None => route_nonzero_window(&registry, &request),
        }
        .map_err(BeastError::Invalid)
    }

    /// The capabilities each manifest in `.beast/plugins/*.toml` would get.
    ///
    /// Nothing is loaded or run: there is no plugin runtime. A manifest that
    /// asks for a protected capability is listed as refused.
    pub fn plugins(&self, workspace: &Path) -> Result<Value> {
        let mut files: Vec<_> = std::fs::read_dir(workspace.join(".beast/plugins"))
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|extension| extension == "toml"))
            .collect();
        files.sort();
        let mut listed = Vec::new();
        for path in files {
            let file = path.file_name().map(|name| name.to_string_lossy().to_string());
            let signed = crate::ext::enforce_signature(
                workspace,
                &path,
                crate::ext::ManifestKind::Plugins,
                self.config.extensions.require_signature,
            );
            if let Err(reason) = signed {
                listed.push(json!({"file": file, "refused": reason, "runs": false}));
                continue;
            }
            let manifest: crate::PluginManifest = toml::from_str(&std::fs::read_to_string(&path)?)
                .map_err(|error| BeastError::Invalid(format!("{}: {error}", path.display())))?;
            listed.push(match self.load_plugin(&manifest) {
                Ok(grant) => json!({
                    "file": file,
                    "name": grant.name,
                    "tools": manifest.tools,
                    "requested": manifest.requested,
                    "granted": grant.effective,
                    "runs": false,
                }),
                Err(error) => json!({
                    "file": file,
                    "name": manifest.name,
                    "refused": error.to_string(),
                    "runs": false,
                }),
            });
        }
        Ok(Value::Array(listed))
    }

    /// Every hypothesis the session recorded, with its status and evidence.
    pub fn hypotheses(&self, session_id: &str) -> Result<Value> {
        self.store.session(session_id)?;
        Ok(crate::hypotheses::report(&self.store.events(session_id)?))
    }

    /// The full text of a shell result that a filter shortened in `session_id`.
    pub fn raw_output(&self, session_id: &str, call_id: &str) -> Result<String> {
        self.store.session(session_id)?;
        crate::raw_output::stored(&self.store.events(session_id)?, call_id).ok_or_else(|| {
            BeastError::Invalid(format!(
                "no stored output for call {call_id}: only a shell result that was shortened has one"
            ))
        })
    }

    /// The compiled context of a session with the diagnostics a person needs
    /// to see why a component was kept, dropped, or is suspect.
    pub fn context_report(&self, session_id: &str) -> Result<Value> {
        self.store.session(session_id)?;
        let components = context_components(&self.store, session_id, "continue", &None)?;
        let compiled = beast_context::compile(&components, 8_000);
        Ok(json!({
            "context": crate::explain_session(&self.store, session_id)?,
            "selection": beast_context::explain(&compiled),
            "lint": beast_context::lint(&components),
            "duplicate_bodies": beast_context::duplicate_bodies(&components),
            "topic_conflicts": beast_context::topic_conflicts(&components),
        }))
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
        // The budget the run would have under the contract's `[budget]` table.
        let (budget, tightened) = match contract {
            Some(contract) => contract.budget_limits().tightened(&budget),
            None => (budget, Vec::new()),
        };
        let decision = self.route_decision(
            profile.clone(),
            beast_kernel::estimate_tokens(task).saturating_add(512),
            None,
        );
        Ok(json!({
            "task": beast_kernel::redact(task),
            "profile": profile,
            "tools": visible_tool_names(&profile),
            "budget": budget,
            "contract_budget_tightened": tightened,
            "transcript_token_budget": self.transcript_budget(),
            "configured_model": {"provider": self.config.provider, "model": self.config.model},
            "router_suggestion": match decision {
                Ok(decision) => json!(decision),
                Err(error) => json!({"error": error.to_string()}),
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

/// Whether this workspace can spawn sub-agents, the configured roles, and the
/// agents recorded for the workspace's sessions (newest first). An agent left
/// `queued` or `running` with no live parent lease is marked `crashed` first.
pub fn agents_report(store: &Store, workspace: &Path, config: &BeastConfig) -> Result<Value> {
    crate::agents::reap_crashed_agents(store, workspace)?;
    let policy = config.policy_for(workspace);
    let enabled =
        policy.allows(&beast_kernel::Capability::SpawnAgent) && config.budget.max_delegations > 0;
    let roles: Vec<Value> = beast_kernel::AgentRole::all()
        .iter()
        .map(|role| {
            let set = config.agents.roles.get(role);
            json!({
                "name": role.as_str(),
                "writes": role.writes(),
                "brief": role.brief(),
                "model": set.and_then(|r| r.model.clone()),
                "max_requests": set.and_then(|r| r.max_requests),
                "max_tokens": set.and_then(|r| r.max_tokens),
            })
        })
        .collect();
    // Sessions store the `--workspace` path as `display()` prints it.
    let rows = store.agents_in_workspace(&workspace.display().to_string())?;
    let agents: Vec<Value> = rows
        .iter()
        .map(|a| {
            json!({
                "id": a.id,
                "role": a.role,
                "state": a.state,
                "task": a.task,
                "parent_session": a.parent_session,
                "session_id": a.session_id,
                "detail": a.detail,
                "created_at": a.created_at,
                "updated_at": a.updated_at,
            })
        })
        .collect();
    let mut report = json!({
        "enabled": enabled,
        "max_parallel": config.agents.max_parallel,
        "roles": roles,
        "agents": agents,
    });
    if !enabled {
        report["how_to_enable"] = json!(
            "set `[policy] allow = [\"spawn_agent\"]` and `[budget] max_delegations = 1` (or more) in .beast/config.toml"
        );
    }
    Ok(report)
}

#[cfg(test)]
mod agents_report_tests {
    use super::*;
    use crate::new_session_row;

    #[test]
    fn agents_report_lists_roles_marks_orphans_crashed_and_tracks_enablement() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path();
        let mut config = BeastConfig::for_workspace(workspace);
        let store = Store::open(&dir.path().join("t.db")).unwrap();
        let session = new_session_row(workspace, "mock", "mock");
        store.create_session(&session).unwrap();
        let done = store.create_agent(&session.id, "reviewer", "review the diff").unwrap();
        store.start_agent(&done, None).unwrap();
        store.finish_agent(&done, "done", "no defects").unwrap();
        let orphan = store.create_agent(&session.id, "implementer", "fix it").unwrap();
        store.start_agent(&orphan, None).unwrap();

        let report = agents_report(&store, workspace, &config).unwrap();
        assert_eq!(report["roles"].as_array().unwrap().len(), 5);
        assert_eq!(report["enabled"], false);
        assert_eq!(report["max_parallel"], 2);
        assert!(report["how_to_enable"].as_str().unwrap().contains("spawn_agent"));
        let agents = report["agents"].as_array().unwrap();
        assert_eq!(agents.len(), 2);
        let state = |id: &str| {
            agents.iter().find(|a| a["id"] == id).unwrap()["state"].as_str().unwrap().to_string()
        };
        assert_eq!(state(&done), "done");
        assert_eq!(state(&orphan), "crashed");

        config.policy.allow.push(beast_kernel::Capability::SpawnAgent);
        let still = agents_report(&store, workspace, &config).unwrap();
        assert_eq!(still["enabled"], false, "policy alone is not enough");
        config.budget.max_delegations = 1;
        let on = agents_report(&store, workspace, &config).unwrap();
        assert_eq!(on["enabled"], true);
        assert!(on.get("how_to_enable").is_none());
    }
}
