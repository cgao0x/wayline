use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use chrono::{Local, Utc};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, RwLock, Semaphore};
use uuid::Uuid;

use wl_core::models::{
    AiExecutionPlanDto, AiMessageDto, AiPlanLogEntry, AiStreamEvent, ApprovalDecision, HostScope,
    NewAuditLog, PlanStatus, RiskLevel, ServerOverview,
};
use wl_core::{AppError, AppResult, BusEvent, Database, EventBus};
use wl_ssh::pty::strip_ansi_sequences;
use wl_ssh::SshPool;
use wl_sync::SecretStore;

use crate::ast::classify_bash_command;
use crate::provider::{
    build_system_prompt, stream_chat_completion_resolved, wrap_untrusted_host_output,
};

pub const PLAN_TTL_SECS: i64 = 300;
const CANARY_MAX_CONCURRENCY: usize = 5;
const MAX_OUTPUT_LINES: usize = 120;
const HEAD_KEEP_LINES: usize = 60;
const TAIL_KEEP_LINES: usize = 40;
const MAX_OUTPUT_CHARS: usize = 8000;
const MAX_AUDIT_SUMMARY_CHARS: usize = 1000;
const MAX_FOLLOWUP_DEPTH: u8 = 1;

/// Lightweight async cancellation token for immediate `@全部主机` circuit-breaking.
#[derive(Clone, Default)]
pub struct CancellationToken {
    inner: Arc<(AtomicBool, Notify)>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.inner.0.store(true, Ordering::SeqCst);
        self.inner.1.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.0.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        self.inner.1.notified().await;
    }
}

#[derive(Debug, Clone)]
pub struct StoredPlan {
    pub session_id: String,
    pub model_used: String,
    pub target_server_ids: Vec<String>,
    pub plan: AiExecutionPlanDto,
}

/// Thread-safe backend store of pending/running AI execution plans enforced by
/// SHA-256 verification and 5-minute TTL expiration.
#[derive(Clone, Default)]
pub struct PendingPlanStore {
    plans: Arc<RwLock<HashMap<String, StoredPlan>>>,
    tokens: Arc<RwLock<HashMap<String, CancellationToken>>>,
}

impl PendingPlanStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn insert(&self, stored: StoredPlan) {
        self.plans
            .write()
            .await
            .insert(stored.plan.plan_id.clone(), stored);
    }

    pub async fn get(&self, plan_id: &str) -> Option<StoredPlan> {
        self.plans.read().await.get(plan_id).cloned()
    }

    pub async fn register_token(&self, plan_id: &str, token: CancellationToken) {
        self.tokens
            .write()
            .await
            .insert(plan_id.to_string(), token);
    }

    pub async fn cancel_running(&self, plan_id: &str) -> bool {
        if let Some(tok) = self.tokens.read().await.get(plan_id) {
            tok.cancel();
            return true;
        }
        false
    }

    pub async fn clear_token(&self, plan_id: &str) {
        self.tokens.write().await.remove(plan_id);
    }
}

/// High-level AI Ops orchestrator coupling LLM streaming, `tree-sitter-bash` AST
/// classification, backend approval validation, `audit_logs`, and Canary execution.
#[derive(Clone)]
pub struct AiOrchestrator {
    pub store: PendingPlanStore,
    db: Database,
    ssh_pool: SshPool,
    secrets: SecretStore,
    event_bus: EventBus,
}

impl AiOrchestrator {
    pub fn new(
        db: Database,
        ssh_pool: SshPool,
        secrets: SecretStore,
        event_bus: EventBus,
    ) -> Self {
        // Any `pending_approval` plan persisted from a prior process cannot be matched
        // against the empty in-memory `PendingPlanStore`, so expire them at startup.
        let _ = db.expire_stale_pending_plans(i64::MAX);
        Self {
            store: PendingPlanStore::new(),
            db,
            ssh_pool,
            secrets,
            event_bus,
        }
    }

    /// Process a user prompt: stream LLM guidance (or deterministic offline plan when no
    /// cloud API key is stored), classify the proposed bash command via `tree-sitter-bash`,
    /// reject `Forbidden` commands, and auto-run or park in `PendingApproval`.
    pub async fn send_prompt<F>(
        &self,
        session_id: &str,
        scope: HostScope,
        model_id: &str,
        prompt: &str,
        attached_terminal_ctx: Option<String>,
        mut on_event: F,
    ) -> AppResult<()>
    where
        F: FnMut(AiStreamEvent) + Send,
    {
        let now = Utc::now().timestamp();
        let servers = self.db.list_servers()?;
        let targets: Vec<ServerOverview> = match &scope {
            HostScope::All => servers,
            HostScope::Single(sid) => {
                let s = servers
                    .into_iter()
                    .find(|x| x.id == *sid)
                    .ok_or_else(|| AppError::NotFound {
                        resource: format!("server:{sid}"),
                    })?;
                vec![s]
            }
        };

        // Load up to 8 most recent user/assistant turns for multi-turn context before appending
        // the current user message, enriching assistant turns with executed plan logs.
        let history: Vec<(String, String)> = self
            .db
            .list_ai_sessions()?
            .into_iter()
            .find(|s| s.id == session_id)
            .map(|s| build_chat_history(&s.messages, None, 8))
            .unwrap_or_default();

        // Persist user message immediately.
        let user_msg_id = format!("u-{}", Uuid::new_v4());
        self.db.append_ai_message(&AiMessageDto {
            id: user_msg_id,
            session_id: session_id.to_string(),
            role: "user".to_string(),
            content: prompt.to_string(),
            plan: None,
            created_at: now,
        })?;

        let ai_msg_id = format!("a-{}", Uuid::new_v4());
        let mut response_text = String::new();
        let system_prompt = build_system_prompt(&targets, &scope);

        // Stream directly from the configured real LLM provider. No offline canned fallback.
        let full_text = stream_chat_completion_resolved(
            &self.db,
            &self.secrets,
            model_id,
            &system_prompt,
            &history,
            prompt,
            attached_terminal_ctx.as_deref(),
            |delta| {
                response_text.push_str(&delta);
                on_event(AiStreamEvent::TextDelta {
                    message_id: ai_msg_id.clone(),
                    delta,
                });
            },
        )
        .await?;

        let shell_blocks = if targets.is_empty() {
            Vec::new()
        } else {
            extract_all_shell_blocks(&full_text)
        };

        if shell_blocks.is_empty() {
            let ai_msg = AiMessageDto {
                id: ai_msg_id,
                session_id: session_id.to_string(),
                role: "assistant".to_string(),
                content: response_text,
                plan: None,
                created_at: Utc::now().timestamp(),
            };
            self.db.append_ai_message(&ai_msg)?;
            return Ok(());
        }

        let plan_now = Utc::now().timestamp();
        let (mut plan, mut stored) = self.validate_and_build_plan(
            session_id,
            model_id,
            prompt,
            &scope,
            &targets,
            &shell_blocks,
            plan_now,
        )?;

        // Backend-enforced auto-execution policy check BEFORE persisting & emitting
        // `PlanProposed`, so auto-run plans never flash `PendingApproval` in UI.
        let settings = self.db.get_settings()?;
        let auto_readonly =
            plan.risk == RiskLevel::ReadOnly && (settings.readonly_auto || !settings.require_approval);
        let auto_unrestricted = plan.risk == RiskLevel::Mutation && !settings.require_approval;
        let will_auto_run = auto_readonly || auto_unrestricted;
        if will_auto_run {
            plan.status = PlanStatus::Running;
            stored.plan.status = PlanStatus::Running;
        }

        let ai_msg = AiMessageDto {
            id: ai_msg_id.clone(),
            session_id: session_id.to_string(),
            role: "assistant".to_string(),
            content: response_text,
            plan: Some(plan.clone()),
            created_at: Utc::now().timestamp(),
        };
        self.db.append_ai_message(&ai_msg)?;
        self.store.insert(stored.clone()).await;

        on_event(AiStreamEvent::PlanProposed {
            message_id: ai_msg_id,
            plan: plan.clone(),
        });

        if will_auto_run {
            let decision = if auto_readonly {
                ApprovalDecision::AutoReadonly
            } else {
                ApprovalDecision::AutoUnrestricted
            };
            self.execute_stored_plan(stored, decision, prompt, 0, &mut on_event)
                .await?;
        }

        Ok(())
    }

    /// Approve a pending execution plan after verifying exact `command_sha256` and 5-minute TTL.
    pub async fn approve_and_execute<F>(
        &self,
        plan_id: &str,
        expected_sha256: &str,
        mut on_event: F,
    ) -> AppResult<()>
    where
        F: FnMut(AiStreamEvent) + Send,
    {
        let now = Utc::now().timestamp();
        let _ = self.db.expire_stale_pending_plans(now);

        let mut stored = self
            .store
            .get(plan_id)
            .await
            .ok_or_else(|| AppError::ApprovalInvalid {
                plan_id: plan_id.to_string(),
            })?;

        if stored.plan.status != PlanStatus::PendingApproval
            || stored.plan.command_sha256 != expected_sha256
            || now > stored.plan.expires_at
        {
            if stored.plan.status == PlanStatus::PendingApproval && now > stored.plan.expires_at {
                stored.plan.status = PlanStatus::Cancelled;
                self.store.insert(stored.clone()).await;
                let _ = self.db.update_ai_message_plan(plan_id, &stored.plan);
            }
            return Err(AppError::ApprovalInvalid {
                plan_id: plan_id.to_string(),
            });
        }

        // Defense-in-depth AST re-check before physical execution.
        let ast = classify_bash_command(&stored.plan.command);
        if ast.risk == RiskLevel::Forbidden {
            return Err(AppError::PolicyForbidden {
                reason: ast
                    .forbidden_reason
                    .unwrap_or_else(|| "命令在二次核验中被拒绝".to_string()),
            });
        }

        let user_goal = self.resolve_user_goal_for_plan(&stored.session_id, plan_id, &stored.plan.title);

        self.execute_stored_plan(
            stored,
            ApprovalDecision::ManualApproved,
            &user_goal,
            0,
            &mut on_event,
        )
        .await
    }

    pub async fn cancel_plan(&self, plan_id: &str) -> AppResult<()> {
        let mut stored = self
            .store
            .get(plan_id)
            .await
            .ok_or_else(|| AppError::NotFound {
                resource: format!("plan:{plan_id}"),
            })?;
        stored.plan.status = PlanStatus::Cancelled;
        self.store.insert(stored.clone()).await;
        self.db.update_ai_message_plan(plan_id, &stored.plan)?;

        self.record_audit(
            plan_id,
            &stored.session_id,
            resolve_audit_server_id(&stored.target_server_ids),
            &stored.plan.target_host_names.join(", "),
            &stored.model_used,
            stored.plan.risk,
            ApprovalDecision::Cancelled,
            &stored.plan.command,
            &stored.plan.command_sha256,
            None,
            Some("用户取消待审批计划".to_string()),
            Some(0),
        )?;
        Ok(())
    }

    pub async fn abort_running_plan(&self, plan_id: &str) -> AppResult<()> {
        let triggered = self.store.cancel_running(plan_id).await;
        if let Some(mut stored) = self.store.get(plan_id).await {
            stored.plan.status = PlanStatus::Cancelled;
            self.store.insert(stored.clone()).await;
            self.db.update_ai_message_plan(plan_id, &stored.plan)?;
            self.record_audit(
                plan_id,
                &stored.session_id,
                resolve_audit_server_id(&stored.target_server_ids),
                &stored.plan.target_host_names.join(", "),
                &stored.model_used,
                stored.plan.risk,
                ApprovalDecision::Aborted,
                &stored.plan.command,
                &stored.plan.command_sha256,
                Some(130),
                Some("已触发 CancellationToken 熔断终止任务".to_string()),
                None,
            )?;
        } else if !triggered {
            return Err(AppError::NotFound {
                resource: format!("plan:{plan_id}"),
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_and_build_plan(
        &self,
        session_id: &str,
        model_id: &str,
        title_hint: &str,
        scope: &HostScope,
        targets: &[ServerOverview],
        shell_blocks: &[String],
        now: i64,
    ) -> AppResult<(AiExecutionPlanDto, StoredPlan)> {
        let audit_server_id = if targets.len() > 1 {
            "all"
        } else {
            targets.first().map(|s| s.id.as_str()).unwrap_or("unknown")
        };
        let target_names = targets
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");

        // Validate EVERY ```bash / ```sh block in the reply individually so a safe first
        // block cannot mask a dangerous second block.
        let mut any_mutation = false;
        for block in shell_blocks {
            let block_ast = classify_bash_command(block);
            if block_ast.risk == RiskLevel::Forbidden {
                let reason = block_ast
                    .forbidden_reason
                    .unwrap_or_else(|| "命令违反 Fail-Closed 安全策略".to_string());
                let block_sha = sha256_hex(block);
                let _ = self.record_audit(
                    &format!("blocked-{}", Uuid::new_v4()),
                    session_id,
                    audit_server_id,
                    &target_names,
                    model_id,
                    RiskLevel::Forbidden,
                    ApprovalDecision::Rejected,
                    block,
                    &block_sha,
                    None,
                    Some(reason.clone()),
                    Some(0),
                );
                return Err(AppError::PolicyForbidden { reason });
            }
            if block_ast.risk == RiskLevel::Mutation {
                any_mutation = true;
            }
        }

        let proposed_cmd = shell_blocks.join("\n");
        let plan_title = infer_plan_title(title_hint, targets);

        // Run Fail-Closed tree-sitter-bash AST classification across the combined script too.
        let mut ast = classify_bash_command(&proposed_cmd);
        let cmd_sha256 = sha256_hex(&proposed_cmd);

        if ast.risk == RiskLevel::Forbidden {
            let reason = ast
                .forbidden_reason
                .unwrap_or_else(|| "命令违反 Fail-Closed 安全策略".to_string());
            let _ = self.record_audit(
                &format!("blocked-{}", Uuid::new_v4()),
                session_id,
                audit_server_id,
                &target_names,
                model_id,
                RiskLevel::Forbidden,
                ApprovalDecision::Rejected,
                &proposed_cmd,
                &cmd_sha256,
                None,
                Some(reason.clone()),
                Some(0),
            );
            return Err(AppError::PolicyForbidden { reason });
        }
        if any_mutation {
            ast.risk = RiskLevel::Mutation;
        }

        let plan_id = format!("plan-{}", Uuid::new_v4());
        let plan = AiExecutionPlanDto {
            plan_id,
            title: plan_title,
            scope: scope.clone(),
            target_host_names: targets.iter().map(|s| s.name.clone()).collect(),
            command: proposed_cmd,
            command_sha256: cmd_sha256,
            risk: ast.risk,
            ast_summary: ast.ast_summary,
            status: PlanStatus::PendingApproval,
            expires_at: now + PLAN_TTL_SECS,
            logs: Vec::new(),
        };

        let stored = StoredPlan {
            session_id: session_id.to_string(),
            model_used: model_id.to_string(),
            target_server_ids: targets.iter().map(|s| s.id.clone()).collect(),
            plan: plan.clone(),
        };
        Ok((plan, stored))
    }

    fn resolve_user_goal_for_plan(&self, session_id: &str, plan_id: &str, fallback: &str) -> String {
        let Ok(sessions) = self.db.list_ai_sessions() else {
            return fallback.to_string();
        };
        let Some(sess) = sessions.into_iter().find(|s| s.id == session_id) else {
            return fallback.to_string();
        };
        let plan_pos = sess
            .messages
            .iter()
            .position(|m| m.plan.as_ref().is_some_and(|p| p.plan_id == plan_id));
        let slice = match plan_pos {
            Some(idx) => &sess.messages[..idx],
            None => &sess.messages[..],
        };
        slice
            .iter()
            .rev()
            .find(|m| m.role == "user" && !m.content.trim().is_empty())
            .map(|m| m.content.clone())
            .unwrap_or_else(|| fallback.to_string())
    }

    fn resolve_targets_for_stored(&self, stored: &StoredPlan) -> Vec<ServerOverview> {
        let all_servers = self.db.list_servers().unwrap_or_default();
        let by_id: HashMap<String, ServerOverview> =
            all_servers.into_iter().map(|s| (s.id.clone(), s)).collect();
        stored
            .target_server_ids
            .iter()
            .filter_map(|id| by_id.get(id).cloned())
            .collect()
    }

    fn execute_stored_plan<'a, F>(
        &'a self,
        mut stored: StoredPlan,
        decision: ApprovalDecision,
        user_goal: &'a str,
        followup_depth: u8,
        on_event: &'a mut F,
    ) -> Pin<Box<dyn Future<Output = AppResult<()>> + Send + 'a>>
    where
        F: FnMut(AiStreamEvent) + Send + 'a,
    {
        Box::pin(async move {
        let plan_id = stored.plan.plan_id.clone();
        stored.plan.status = PlanStatus::Running;
        self.store.insert(stored.clone()).await;
        self.db.update_ai_message_plan(&plan_id, &stored.plan)?;

        let token = CancellationToken::new();
        self.store.register_token(&plan_id, token.clone()).await;
        let started_at = Instant::now();

        let is_canary_fleet = stored.plan.scope == HostScope::All
            && stored.plan.risk == RiskLevel::Mutation
            && stored.target_server_ids.len() > 1;

        let mut final_exit: i32 = 0;
        let mut final_status = PlanStatus::Completed;

        if is_canary_fleet {
            // Stage 1: Canary on server [0]
            let canary_id = stored.target_server_ids[0].clone();
            let canary_name = stored
                .plan
                .target_host_names
                .first()
                .cloned()
                .unwrap_or_else(|| canary_id.clone());

            emit_log(
                &mut stored.plan,
                on_event,
                &canary_name,
                "info",
                "Canary 阶段：优先在首台主机执行并验证退出码",
            );

            let canary_res = self
                .exec_single_host_cancellable(&canary_id, &stored.plan.command, &token)
                .await;

            match canary_res {
                Ok(out) if out.exit_code == 0 => {
                    emit_log(
                        &mut stored.plan,
                        on_event,
                        &canary_name,
                        "ok",
                        format_full_exec_output(&out.stdout, &out.stderr, Some(0)),
                    );
                }
                Ok(out) => {
                    final_exit = out.exit_code;
                    final_status = PlanStatus::Failed;
                    token.cancel();
                    let detail = format_full_exec_output(&out.stdout, &out.stderr, Some(out.exit_code));
                    emit_log(
                        &mut stored.plan,
                        on_event,
                        &canary_name,
                        "err",
                        format!(
                            "Canary 主机退出码 {}，自动触发熔断停止其余主机:\n{}",
                            out.exit_code,
                            detail
                        ),
                    );
                }
                Err(err) => {
                    if token.is_cancelled() {
                        final_exit = 130;
                        final_status = PlanStatus::Cancelled;
                        emit_log(
                            &mut stored.plan,
                            on_event,
                            &canary_name,
                            "warn",
                            "任务已被用户中止",
                        );
                    } else {
                        final_exit = 1;
                        final_status = PlanStatus::Failed;
                        token.cancel();
                        emit_log(
                            &mut stored.plan,
                            on_event,
                            &canary_name,
                            "err",
                            format!("Canary 执行异常，触发熔断: {err}"),
                        );
                    }
                }
            }

            // Stage 2: Fan-out remaining hosts bounded by Semaphore(5)
            if final_status == PlanStatus::Completed && !token.is_cancelled() {
                let sem = Arc::new(Semaphore::new(CANARY_MAX_CONCURRENCY));
                let mut handles = Vec::new();
                for idx in 1..stored.target_server_ids.len() {
                    let sid = stored.target_server_ids[idx].clone();
                    let sname = stored
                        .plan
                        .target_host_names
                        .get(idx)
                        .cloned()
                        .unwrap_or_else(|| sid.clone());
                    let cmd = stored.plan.command.clone();
                    let perm = Arc::clone(&sem);
                    let tok = token.clone();
                    let pool = self.ssh_pool.clone();
                    let db = self.db.clone();
                    let secrets = self.secrets.clone();

                    handles.push(tokio::spawn(async move {
                        let _permit = perm.acquire_owned().await.ok();
                        if tok.is_cancelled() {
                            return (
                                sname,
                                Err(AppError::SshError {
                                    message: "execution aborted via CancellationToken".to_string(),
                                }),
                            );
                        }
                        let res = pool
                            .exec_command_cancellable(&db, &secrets, &sid, &cmd, tok.cancelled())
                            .await;
                        if let Ok(ref out) = res {
                            if out.exit_code != 0 {
                                tok.cancel();
                            }
                        } else if !tok.is_cancelled() {
                            tok.cancel();
                        }
                        (sname, res)
                    }));
                }

                for h in handles {
                    if let Ok((sname, res)) = h.await {
                        match res {
                            Ok(out) if out.exit_code == 0 => {
                                emit_log(
                                    &mut stored.plan,
                                    on_event,
                                    &sname,
                                    "ok",
                                    format_full_exec_output(&out.stdout, &out.stderr, Some(0)),
                                );
                            }
                            Ok(out) => {
                                final_exit = out.exit_code;
                                final_status = PlanStatus::Failed;
                                let detail = format_full_exec_output(
                                    &out.stdout,
                                    &out.stderr,
                                    Some(out.exit_code),
                                );
                                emit_log(
                                    &mut stored.plan,
                                    on_event,
                                    &sname,
                                    "err",
                                    format!(
                                        "节点退出码 {}，已熔断后续批次:\n{}",
                                        out.exit_code, detail
                                    ),
                                );
                            }
                            Err(err) => {
                                if token.is_cancelled() && final_status == PlanStatus::Completed {
                                    final_status = PlanStatus::Cancelled;
                                    final_exit = 130;
                                    emit_log(&mut stored.plan, on_event, &sname, "warn", "任务已被用户中止");
                                } else {
                                    final_status = PlanStatus::Failed;
                                    final_exit = 1;
                                    emit_log(&mut stored.plan, on_event, &sname, "err", err.to_string());
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // Single-host or fleet ReadOnly execution
            for (idx, sid) in stored.target_server_ids.iter().enumerate() {
                if token.is_cancelled() {
                    final_status = PlanStatus::Cancelled;
                    final_exit = 130;
                    break;
                }
                let sname = stored
                    .plan
                    .target_host_names
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| sid.clone());
                emit_log(
                    &mut stored.plan,
                    on_event,
                    &sname,
                    "info",
                    "正在连接目标主机并执行命令…",
                );
                match self
                    .exec_single_host_cancellable(sid, &stored.plan.command, &token)
                    .await
                {
                    Ok(out) if out.exit_code == 0 => {
                        emit_log(
                            &mut stored.plan,
                            on_event,
                            &sname,
                            "ok",
                            format_full_exec_output(&out.stdout, &out.stderr, Some(0)),
                        );
                    }
                    Ok(out) => {
                        final_exit = out.exit_code;
                        final_status = PlanStatus::Failed;
                        let detail =
                            format_full_exec_output(&out.stdout, &out.stderr, Some(out.exit_code));
                        emit_log(
                            &mut stored.plan,
                            on_event,
                            &sname,
                            "err",
                            format!("exit {}:\n{}", out.exit_code, detail),
                        );
                    }
                    Err(err) => {
                        if token.is_cancelled() {
                            final_exit = 130;
                            final_status = PlanStatus::Cancelled;
                            emit_log(&mut stored.plan, on_event, &sname, "warn", "任务已被用户中止");
                            break;
                        } else {
                            final_exit = 1;
                            final_status = PlanStatus::Failed;
                            emit_log(&mut stored.plan, on_event, &sname, "err", err.to_string());
                        }
                    }
                }
            }
        }

        if token.is_cancelled() && final_status == PlanStatus::Completed {
            final_status = PlanStatus::Cancelled;
            final_exit = 130;
        }

        self.store.clear_token(&plan_id).await;
        stored.plan.status = final_status;
        self.store.insert(stored.clone()).await;
        self.db.update_ai_message_plan(&plan_id, &stored.plan)?;

        let duration_ms = started_at.elapsed().as_millis() as i64;
        let audit_server_id = resolve_audit_server_id(&stored.target_server_ids);
        let summary = build_audit_output_summary(&stored.plan.logs, final_exit);

        // `abort_running_plan` already inserts an `ApprovalDecision::Aborted` audit row;
        // do not append a second duplicate audit entry when cancelled.
        if final_status != PlanStatus::Cancelled {
            self.record_audit(
                &plan_id,
                &stored.session_id,
                audit_server_id,
                &stored.plan.target_host_names.join(", "),
                &stored.model_used,
                stored.plan.risk,
                decision,
                &stored.plan.command,
                &stored.plan.command_sha256,
                Some(final_exit),
                Some(summary),
                Some(duration_ms),
            )?;
        }

        on_event(AiStreamEvent::PlanFinished {
            plan_id,
            status: final_status,
            exit_code: Some(final_exit),
        });

        if final_status != PlanStatus::Cancelled {
            self.run_post_execution_analysis(
                &stored,
                final_status,
                final_exit,
                user_goal,
                followup_depth,
                on_event,
            )
            .await?;
        }

        Ok(())
        })
    }

    async fn run_post_execution_analysis<F>(
        &self,
        stored: &StoredPlan,
        final_status: PlanStatus,
        final_exit: i32,
        user_goal: &str,
        followup_depth: u8,
        on_event: &mut F,
    ) -> AppResult<()>
    where
        F: FnMut(AiStreamEvent) + Send,
    {
        let targets = self.resolve_targets_for_stored(stored);
        let system_prompt = build_system_prompt(&targets, &stored.plan.scope);

        let history: Vec<(String, String)> = self
            .db
            .list_ai_sessions()?
            .into_iter()
            .find(|s| s.id == stored.session_id)
            .map(|s| build_chat_history(&s.messages, Some(&stored.plan.plan_id), 8))
            .unwrap_or_default();

        let effective_goal = if user_goal.trim().is_empty() {
            stored.plan.title.as_str()
        } else {
            user_goal
        };

        let result_logs: Vec<&AiPlanLogEntry> = stored
            .plan
            .logs
            .iter()
            .filter(|l| l.level != "info")
            .collect();
        let logs_for_prompt: Vec<&AiPlanLogEntry> = if result_logs.is_empty() {
            stored.plan.logs.iter().collect()
        } else {
            result_logs
        };

        let mut wrapped_outputs = Vec::new();
        for entry in logs_for_prompt {
            let wrapped = wrap_untrusted_host_output(&entry.line);
            wrapped_outputs.push(format!(
                "主机 `{}` (级别: {}):\n{}",
                entry.host_name, entry.level, wrapped
            ));
        }
        if wrapped_outputs.is_empty() {
            wrapped_outputs.push(wrap_untrusted_host_output(&format!(
                "(无输出，exit_code={final_exit})"
            )));
        }

        let followup_instruction = if followup_depth < MAX_FOLLOWUP_DEPTH {
            "请用中文直接给出清晰、可执行的诊断结论与建议：\n\
             - 如果以上输出已足够回答用户问题或诊断结论已明确，**严禁**再输出任何 ```bash 代码块；\n\
             - 仅当确实缺少关键信息需要继续探测，或需要实施修复时，才在回复末尾输出一个 ```bash 代码块（不要重复执行刚才已经运行过的命令）。"
        } else {
            "本轮为最终诊断汇总阶段。请用中文直接给出清晰结论与建议，**严禁**再输出任何 ```bash 代码块。"
        };

        let analysis_prompt = format!(
            "用户原始需求：{effective_goal}\n\
             执行计划：{title}\n\
             执行状态：{final_status:?}（exit_code={final_exit}）\n\
             已执行命令：\n{command}\n\n\
             各主机真实执行输出：\n{outputs}\n\n\
             {followup_instruction}",
            title = stored.plan.title,
            command = stored.plan.command,
            outputs = wrapped_outputs.join("\n\n"),
        );

        let analysis_msg_id = format!("a-{}", Uuid::new_v4());
        let mut analysis_text = String::new();

        let stream_res = stream_chat_completion_resolved(
            &self.db,
            &self.secrets,
            &stored.model_used,
            &system_prompt,
            &history,
            &analysis_prompt,
            None,
            |delta| {
                analysis_text.push_str(&delta);
                on_event(AiStreamEvent::TextDelta {
                    message_id: analysis_msg_id.clone(),
                    delta,
                });
            },
        )
        .await;

        let full_text = match stream_res {
            Ok(txt) => txt,
            Err(err) => {
                on_event(AiStreamEvent::Error {
                    message: format!("命令已执行完成，但自动诊断分析失败: {err}"),
                });
                return Ok(());
            }
        };

        let shell_blocks = if targets.is_empty() || followup_depth >= MAX_FOLLOWUP_DEPTH {
            Vec::new()
        } else {
            extract_all_shell_blocks(&full_text)
        };

        if shell_blocks.is_empty() {
            self.db.append_ai_message(&AiMessageDto {
                id: analysis_msg_id,
                session_id: stored.session_id.clone(),
                role: "assistant".to_string(),
                content: analysis_text,
                plan: None,
                created_at: Utc::now().timestamp(),
            })?;
            return Ok(());
        }

        let now = Utc::now().timestamp();
        let (mut followup_plan, mut followup_stored) = match self.validate_and_build_plan(
            &stored.session_id,
            &stored.model_used,
            effective_goal,
            &stored.plan.scope,
            &targets,
            &shell_blocks,
            now,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = self.db.append_ai_message(&AiMessageDto {
                    id: analysis_msg_id,
                    session_id: stored.session_id.clone(),
                    role: "assistant".to_string(),
                    content: analysis_text,
                    plan: None,
                    created_at: now,
                });
                return Err(err);
            }
        };

        // Follow-up plans only auto-run if strictly ReadOnly and auto-readonly is enabled;
        // Mutation commands ALWAYS require explicit manual approval in follow-ups.
        let settings = self.db.get_settings()?;
        let auto_readonly = followup_plan.risk == RiskLevel::ReadOnly
            && (settings.readonly_auto || !settings.require_approval);
        if auto_readonly {
            followup_plan.status = PlanStatus::Running;
            followup_stored.plan.status = PlanStatus::Running;
        }

        self.db.append_ai_message(&AiMessageDto {
            id: analysis_msg_id.clone(),
            session_id: stored.session_id.clone(),
            role: "assistant".to_string(),
            content: analysis_text,
            plan: Some(followup_plan.clone()),
            created_at: now,
        })?;
        self.store.insert(followup_stored.clone()).await;

        on_event(AiStreamEvent::PlanProposed {
            message_id: analysis_msg_id,
            plan: followup_plan.clone(),
        });

        if auto_readonly {
            self.execute_stored_plan(
                followup_stored,
                ApprovalDecision::AutoReadonly,
                effective_goal,
                followup_depth + 1,
                on_event,
            )
            .await?;
        }

        Ok(())
    }

    async fn exec_single_host_cancellable(
        &self,
        server_id: &str,
        command: &str,
        token: &CancellationToken,
    ) -> AppResult<wl_ssh::ExecOutput> {
        self.ssh_pool
            .exec_command_cancellable(&self.db, &self.secrets, server_id, command, token.cancelled())
            .await
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        plan_id: &str,
        session_id: &str,
        server_id: &str,
        server_name: &str,
        model_used: &str,
        risk_level: RiskLevel,
        approval_decision: ApprovalDecision,
        command_text: &str,
        command_sha256: &str,
        exit_code: Option<i32>,
        output_summary: Option<String>,
        duration_ms: Option<i64>,
    ) -> AppResult<()> {
        let entry = NewAuditLog {
            plan_id: plan_id.to_string(),
            session_id: session_id.to_string(),
            server_id: server_id.to_string(),
            server_name: server_name.to_string(),
            model_used: model_used.to_string(),
            risk_level,
            approval_decision,
            command_text: command_text.to_string(),
            command_sha256: command_sha256.to_string(),
            exit_code,
            output_summary,
            duration_ms,
            created_at: Utc::now().timestamp(),
        };
        let id = self.db.insert_audit_log(&entry)?;
        self.event_bus.publish(BusEvent::AuditLogged(wl_core::models::AuditLogDto {
            id,
            plan_id: entry.plan_id,
            session_id: entry.session_id,
            server_id: entry.server_id,
            server_name: entry.server_name,
            model_used: entry.model_used,
            risk_level: entry.risk_level,
            approval_decision: entry.approval_decision,
            command_text: entry.command_text,
            command_sha256: entry.command_sha256,
            exit_code: entry.exit_code,
            output_summary: entry.output_summary,
            duration_ms: entry.duration_ms,
            created_at: entry.created_at,
        }));
        Ok(())
    }
}

fn emit_log<F>(
    plan: &mut AiExecutionPlanDto,
    on_event: &mut F,
    host_name: &str,
    level: &str,
    line: impl Into<String>,
) where
    F: FnMut(AiStreamEvent),
{
    let line_str = line.into();
    let ts = Local::now().format("%H:%M:%S").to_string();
    plan.logs.push(AiPlanLogEntry {
        host_name: host_name.to_string(),
        ts: ts.clone(),
        level: level.to_string(),
        line: line_str.clone(),
    });
    on_event(AiStreamEvent::PlanLog {
        plan_id: plan.plan_id.clone(),
        host_name: host_name.to_string(),
        ts,
        level: level.to_string(),
        line: line_str,
    });
}

fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

/// Format multi-line stdout/stderr output cleanly for UI logs and LLM feedback:
/// - Strips ANSI escape sequences;
/// - Preserves both stdout and stderr (even when exit_code == 0, e.g. `nginx -t`);
/// - Caps at 120 lines (keeping first 60 + omission marker + last 40 when exceeded) and 8000 chars.
pub fn format_full_exec_output(stdout: &str, stderr: &str, exit_code: Option<i32>) -> String {
    let clean_out = strip_ansi_sequences(stdout).trim_end().to_string();
    let clean_err = strip_ansi_sequences(stderr).trim_end().to_string();

    let combined = match (clean_out.is_empty(), clean_err.is_empty()) {
        (false, false) => format!("{clean_out}\n--- stderr ---\n{clean_err}"),
        (false, true) => clean_out,
        (true, false) => format!("[stderr]\n{clean_err}"),
        (true, true) => {
            return match exit_code {
                Some(code) => format!("exit_code={code}"),
                None => "(无输出)".to_string(),
            };
        }
    };

    let lines: Vec<&str> = combined.lines().collect();
    let line_capped = if lines.len() > MAX_OUTPUT_LINES {
        let omitted = lines.len() - (HEAD_KEEP_LINES + TAIL_KEEP_LINES);
        let head = lines[..HEAD_KEEP_LINES].join("\n");
        let tail = lines[lines.len() - TAIL_KEEP_LINES..].join("\n");
        format!("{head}\n... [已省略 {omitted} 行] ...\n{tail}")
    } else {
        combined
    };

    let total_chars = line_capped.chars().count();
    if total_chars > MAX_OUTPUT_CHARS {
        let head_budget = 3900;
        let tail_budget = 3900;
        let head: String = line_capped.chars().take(head_budget).collect();
        let tail: String = line_capped
            .chars()
            .skip(total_chars.saturating_sub(tail_budget))
            .collect();
        format!("{head}\n... [内容过长，已省略中间部分] ...\n{tail}")
    } else {
        line_capped
    }
}

fn truncate_chars_with_ellipsis(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = raw.chars().count();
    if count <= max_chars {
        return raw.to_string();
    }
    if max_chars <= 3 {
        return raw.chars().take(max_chars).collect();
    }
    let mut out: String = raw.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn build_audit_output_summary(logs: &[AiPlanLogEntry], final_exit: i32) -> String {
    let result_logs: Vec<&AiPlanLogEntry> = logs.iter().filter(|l| l.level != "info").collect();
    let chosen: Vec<&AiPlanLogEntry> = if result_logs.is_empty() {
        logs.iter().collect()
    } else {
        result_logs
    };
    if chosen.is_empty() {
        return format!("exit={final_exit}");
    }
    let n = chosen.len();
    let sep_budget = n.saturating_sub(1) * 3;
    let per_entry_max = MAX_AUDIT_SUMMARY_CHARS.saturating_sub(sep_budget) / n.max(1);
    let mut parts = Vec::with_capacity(n);
    for entry in chosen {
        let prefix = format!("[{}] ", entry.host_name);
        let prefix_chars = prefix.chars().count();
        let single_line = entry
            .line
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let body_budget = per_entry_max.saturating_sub(prefix_chars).max(16);
        let body = truncate_chars_with_ellipsis(&single_line, body_budget);
        parts.push(format!("{prefix}{body}"));
    }
    truncate_chars_with_ellipsis(&parts.join(" | "), MAX_AUDIT_SUMMARY_CHARS)
}

fn resolve_audit_server_id(target_server_ids: &[String]) -> &str {
    if target_server_ids.len() > 1 {
        "all"
    } else {
        target_server_ids
            .first()
            .map(String::as_str)
            .unwrap_or("all")
    }
}

fn build_chat_history(
    messages: &[AiMessageDto],
    exclude_plan_id: Option<&str>,
    limit: usize,
) -> Vec<(String, String)> {
    let msgs: Vec<(String, String)> = messages
        .iter()
        .filter(|m| {
            (m.role == "user" || m.role == "assistant")
                && m.id != "m0"
                && !exclude_plan_id.is_some_and(|pid| {
                    m.plan.as_ref().is_some_and(|p| p.plan_id == pid)
                })
                && (!m.content.trim().is_empty()
                    || m.plan.as_ref().is_some_and(|p| !p.logs.is_empty()))
        })
        .map(|m| {
            let content = if m.role == "assistant" {
                if let Some(plan) = m.plan.as_ref().filter(|p| !p.logs.is_empty()) {
                    let host_logs: Vec<String> = plan
                        .logs
                        .iter()
                        .filter(|l| l.level != "info")
                        .map(|l| format!("[{}][{}] {}", l.host_name, l.level, l.line))
                        .collect();
                    let logs_body = if host_logs.is_empty() {
                        plan.logs
                            .iter()
                            .map(|l| format!("[{}][{}] {}", l.host_name, l.level, l.line))
                            .collect::<Vec<_>>()
                            .join("\n")
                    } else {
                        host_logs.join("\n")
                    };
                    let exec_block = format!(
                        "已执行命令: {}\n计划状态: {:?}\n执行输出:\n{}",
                        plan.command, plan.status, logs_body
                    );
                    let wrapped = wrap_untrusted_host_output(&exec_block);
                    if m.content.trim().is_empty() {
                        wrapped
                    } else {
                        format!("{}\n\n{wrapped}", m.content)
                    }
                } else {
                    m.content.clone()
                }
            } else {
                m.content.clone()
            };
            (m.role.clone(), content)
        })
        .collect();
    let start = msgs.len().saturating_sub(limit);
    msgs[start..].to_vec()
}

/// Extract ALL ```` ```bash ```` and ```` ```sh ```` fenced code blocks in order.
fn extract_all_shell_blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut in_shell_fence = false;
    let mut in_other_fence = false;
    let mut current = Vec::new();

    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if let Some(after_ticks) = trimmed.strip_prefix("```") {
            if in_shell_fence {
                let body = current.join("\n").trim().to_string();
                if !body.is_empty() {
                    blocks.push(body);
                }
                current.clear();
                in_shell_fence = false;
                continue;
            }
            if in_other_fence {
                in_other_fence = false;
                continue;
            }
            let lang = after_ticks
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(lang.as_str(), "bash" | "sh" | "shell") {
                // Handle single-line fenced block e.g. ```bash uptime```
                if let Some(rest_after_lang) = after_ticks
                    .trim_start()
                    .strip_prefix(&lang)
                    .map(str::trim_start)
                {
                    if let Some(inline_body) = rest_after_lang.strip_suffix("```") {
                        let clean = inline_body.trim();
                        if !clean.is_empty() {
                            blocks.push(clean.to_string());
                        }
                        continue;
                    }
                }
                in_shell_fence = true;
                current.clear();
            } else {
                in_other_fence = true;
            }
            continue;
        }

        if in_shell_fence {
            current.push(line);
        }
    }

    blocks
}

fn infer_plan_title(prompt: &str, targets: &[ServerOverview]) -> String {
    let label = if targets.len() > 1 {
        format!("全部 {} 台主机", targets.len())
    } else {
        targets
            .first()
            .map(|s| s.name.clone())
            .unwrap_or_else(|| "Target".to_string())
    };
    if prompt.contains("502") || prompt.to_ascii_lowercase().contains("nginx") {
        format!("排查 Nginx 502 与 TLS -> {label}")
    } else if prompt.contains("双路") {
        format!("部署双路防封节点 -> {label}")
    } else {
        format!("AI 执行计划 -> {label}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_all_bash_and_sh_blocks_and_catches_hidden_danger() {
        let md = "\
Step 1:
```bash
uptime
```
Step 2:
```sh
sudo rm -rf /var
```";
        let blocks = extract_all_shell_blocks(md);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0], "uptime");
        assert_eq!(blocks[1], "sudo rm -rf /var");
        assert_eq!(classify_bash_command(&blocks[0]).risk, RiskLevel::ReadOnly);
        assert_eq!(classify_bash_command(&blocks[1]).risk, RiskLevel::Forbidden);
    }

    #[test]
    fn startup_expires_stale_pending_plans_in_db() {
        let db = Database::open_in_memory().unwrap();
        let now = Utc::now().timestamp();
        let plan = AiExecutionPlanDto {
            plan_id: "plan-stale".to_string(),
            title: "Stale".to_string(),
            scope: HostScope::All,
            target_host_names: vec!["node-1".to_string()],
            command: "uptime".to_string(),
            command_sha256: "abc".to_string(),
            risk: RiskLevel::ReadOnly,
            ast_summary: vec![],
            status: PlanStatus::PendingApproval,
            expires_at: now + 300,
            logs: vec![],
        };
        db.append_ai_message(&AiMessageDto {
            id: "msg-stale".to_string(),
            session_id: "sess-default".to_string(),
            role: "assistant".to_string(),
            content: "pending".to_string(),
            plan: Some(plan),
            created_at: now,
        })
        .unwrap();

        let _orch = AiOrchestrator::new(
            db.clone(),
            SshPool::new(),
            SecretStore::new(),
            EventBus::default(),
        );
        let sessions = db.list_ai_sessions().unwrap();
        let msg = sessions[0]
            .messages
            .iter()
            .find(|m| m.id == "msg-stale")
            .unwrap();
        assert_eq!(msg.plan.as_ref().unwrap().status, PlanStatus::Cancelled);
    }

    #[test]
    fn format_full_exec_output_preserves_multiline_and_truncates_bounds() {
        let mut lines = Vec::new();
        for i in 1..=30 {
            lines.push(format!("\x1b[32mline-{i}\x1b[0m"));
        }
        let multi = lines.join("\n");
        let out = format_full_exec_output(&multi, "warn-stderr", Some(0));
        assert!(!out.contains("\x1b["));
        assert!(out.contains("line-1"));
        assert!(out.contains("line-15"));
        assert!(out.contains("line-30"));
        assert!(out.contains("warn-stderr"));
        assert!(!out.contains("已省略"));

        // Exceed 120 lines -> keeps first 60 + omission marker + last 40
        let many: String = (1..=150).map(|i| format!("row-{i}")).collect::<Vec<_>>().join("\n");
        let truncated = format_full_exec_output(&many, "", Some(0));
        assert!(truncated.contains("row-1"));
        assert!(truncated.contains("row-60"));
        assert!(!truncated.contains("\nrow-75\n"));
        assert!(truncated.contains("... [已省略 50 行] ..."));
        assert!(truncated.contains("row-111"));
        assert!(truncated.contains("row-150"));

        // Exceed 8000 chars on single line -> bounded <= 8000 chars
        let huge = "a".repeat(12000);
        let char_bounded = format_full_exec_output(&huge, "", Some(1));
        assert!(char_bounded.chars().count() <= MAX_OUTPUT_CHARS);
        assert!(char_bounded.contains("内容过长"));
    }

    #[test]
    fn build_audit_summary_aggregates_all_hosts_within_limit() {
        let logs = vec![
            AiPlanLogEntry {
                host_name: "node-1".to_string(),
                ts: "12:00:00".to_string(),
                level: "info".to_string(),
                line: "Canary banner".to_string(),
            },
            AiPlanLogEntry {
                host_name: "node-1".to_string(),
                ts: "12:00:01".to_string(),
                level: "ok".to_string(),
                line: "x".repeat(600),
            },
            AiPlanLogEntry {
                host_name: "node-2".to_string(),
                ts: "12:00:02".to_string(),
                level: "ok".to_string(),
                line: "y".repeat(600),
            },
            AiPlanLogEntry {
                host_name: "node-3".to_string(),
                ts: "12:00:03".to_string(),
                level: "err".to_string(),
                line: "connection refused".to_string(),
            },
        ];
        let summary = build_audit_output_summary(&logs, 1);
        assert!(summary.chars().count() <= MAX_AUDIT_SUMMARY_CHARS);
        assert!(summary.contains("[node-1]"));
        assert!(summary.contains("[node-2]"));
        assert!(summary.contains("[node-3] connection refused"));
    }

    #[test]
    fn build_chat_history_includes_executed_plan_outputs_wrapped() {
        let now = Utc::now().timestamp();
        let plan = AiExecutionPlanDto {
            plan_id: "plan-1".to_string(),
            title: "Check nginx".to_string(),
            scope: HostScope::Single("srv-1".to_string()),
            target_host_names: vec!["srv-1".to_string()],
            command: "docker logs --tail 20 nginx".to_string(),
            command_sha256: "deadbeef".to_string(),
            risk: RiskLevel::ReadOnly,
            ast_summary: vec![],
            status: PlanStatus::Completed,
            expires_at: now + 300,
            logs: vec![AiPlanLogEntry {
                host_name: "srv-1".to_string(),
                ts: "12:00:00".to_string(),
                level: "ok".to_string(),
                line: "502 Bad Gateway upstream 127.0.0.1:8080".to_string(),
            }],
        };
        let messages = vec![
            AiMessageDto {
                id: "u1".to_string(),
                session_id: "s1".to_string(),
                role: "user".to_string(),
                content: "check 502".to_string(),
                plan: None,
                created_at: now,
            },
            AiMessageDto {
                id: "a1".to_string(),
                session_id: "s1".to_string(),
                role: "assistant".to_string(),
                content: "Checking logs".to_string(),
                plan: Some(plan),
                created_at: now + 1,
            },
        ];
        let history = build_chat_history(&messages, None, 8);
        assert_eq!(history.len(), 2);
        assert!(history[1].1.contains("docker logs --tail 20 nginx"));
        assert!(history[1].1.contains("<untrusted_host_output nonce=\""));
        assert!(history[1].1.contains("502 Bad Gateway upstream 127.0.0.1:8080"));
    }
}
