use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use chrono::{Local, Utc};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, RwLock, Semaphore};
use uuid::Uuid;

use ot_core::models::{
    AiExecutionPlanDto, AiMessageDto, AiPlanLogEntry, AiStreamEvent, ApprovalDecision, HostScope,
    NewAuditLog, PlanStatus, RiskLevel, ServerOverview,
};
use ot_core::{AppError, AppResult, BusEvent, Database, EventBus};
use ot_ssh::SshPool;
use ot_sync::SecretStore;

use crate::ast::classify_bash_command;
use crate::provider::stream_chat_completion_with_history;

pub const PLAN_TTL_SECS: i64 = 300;
const CANARY_MAX_CONCURRENCY: usize = 5;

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
        // the current user message.
        let history: Vec<(String, String)> = self
            .db
            .list_ai_sessions()?
            .into_iter()
            .find(|s| s.id == session_id)
            .map(|s| {
                let msgs: Vec<(String, String)> = s
                    .messages
                    .into_iter()
                    .filter(|m| {
                        (m.role == "user" || m.role == "assistant")
                            && m.id != "m0"
                            && !m.content.trim().is_empty()
                    })
                    .map(|m| (m.role, m.content))
                    .collect();
                let start = msgs.len().saturating_sub(8);
                msgs[start..].to_vec()
            })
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

        // Stream directly from the configured real LLM provider. No offline canned fallback.
        let full_text = stream_chat_completion_with_history(
            &self.secrets,
            model_id,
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

        // Validate EVERY ```bash / ```sh block in the reply individually so a safe first
        // block cannot mask a dangerous second block.
        let mut any_mutation = false;
        for block in &shell_blocks {
            let block_ast = classify_bash_command(block);
            if block_ast.risk == RiskLevel::Forbidden {
                let reason = block_ast
                    .forbidden_reason
                    .unwrap_or_else(|| "命令违反 Fail-Closed 安全策略".to_string());
                let block_sha = sha256_hex(block);
                let _ = self.record_audit(
                    &format!("blocked-{}", Uuid::new_v4()),
                    session_id,
                    targets.first().map(|s| s.id.as_str()).unwrap_or("unknown"),
                    &targets.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", "),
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
        let plan_title = infer_plan_title(prompt, &targets);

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
                targets.first().map(|s| s.id.as_str()).unwrap_or("unknown"),
                &targets.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", "),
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
            plan_id: plan_id.clone(),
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

        let ai_msg = AiMessageDto {
            id: ai_msg_id.clone(),
            session_id: session_id.to_string(),
            role: "assistant".to_string(),
            content: response_text,
            plan: Some(plan.clone()),
            created_at: Utc::now().timestamp(),
        };
        self.db.append_ai_message(&ai_msg)?;

        let stored = StoredPlan {
            session_id: session_id.to_string(),
            model_used: model_id.to_string(),
            target_server_ids: targets.iter().map(|s| s.id.clone()).collect(),
            plan: plan.clone(),
        };
        self.store.insert(stored.clone()).await;

        on_event(AiStreamEvent::PlanProposed {
            message_id: ai_msg_id,
            plan: plan.clone(),
        });

        // Backend-enforced auto-execution policy check.
        let settings = self.db.get_settings()?;
        let auto_readonly =
            plan.risk == RiskLevel::ReadOnly && (settings.readonly_auto || !settings.require_approval);
        let auto_unrestricted = plan.risk == RiskLevel::Mutation && !settings.require_approval;

        if auto_readonly || auto_unrestricted {
            let decision = if auto_readonly {
                ApprovalDecision::AutoReadonly
            } else {
                ApprovalDecision::AutoUnrestricted
            };
            self.execute_stored_plan(stored, decision, &mut on_event).await?;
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

        self.execute_stored_plan(stored, ApprovalDecision::ManualApproved, &mut on_event)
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
            stored.target_server_ids.first().map(String::as_str).unwrap_or("all"),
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
                stored.target_server_ids.first().map(String::as_str).unwrap_or("all"),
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

    async fn execute_stored_plan<F>(
        &self,
        mut stored: StoredPlan,
        decision: ApprovalDecision,
        on_event: &mut F,
    ) -> AppResult<()>
    where
        F: FnMut(AiStreamEvent) + Send,
    {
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
                        summarize_output(&out.stdout, 0),
                    );
                }
                Ok(out) => {
                    final_exit = out.exit_code;
                    final_status = PlanStatus::Failed;
                    token.cancel();
                    emit_log(
                        &mut stored.plan,
                        on_event,
                        &canary_name,
                        "err",
                        format!(
                            "Canary 主机退出码 {}，自动触发熔断停止其余主机: {}",
                            out.exit_code,
                            out.stderr.trim()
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
                                    summarize_output(&out.stdout, 0),
                                );
                            }
                            Ok(out) => {
                                final_exit = out.exit_code;
                                final_status = PlanStatus::Failed;
                                emit_log(
                                    &mut stored.plan,
                                    on_event,
                                    &sname,
                                    "err",
                                    format!("节点退出码 {}，已熔断后续批次", out.exit_code),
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
                            summarize_output(&out.stdout, 0),
                        );
                    }
                    Ok(out) => {
                        final_exit = out.exit_code;
                        final_status = PlanStatus::Failed;
                        emit_log(
                            &mut stored.plan,
                            on_event,
                            &sname,
                            "err",
                            format!("exit {}: {}", out.exit_code, out.stderr.trim()),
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
        let summary = stored
            .plan
            .logs
            .last()
            .map(|l| l.line.clone())
            .unwrap_or_else(|| format!("exit={final_exit}"));

        // `abort_running_plan` already inserts an `ApprovalDecision::Aborted` audit row;
        // do not append a second duplicate audit entry when cancelled.
        if final_status != PlanStatus::Cancelled {
            self.record_audit(
                &plan_id,
                &stored.session_id,
                stored.target_server_ids.first().map(String::as_str).unwrap_or("all"),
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

        Ok(())
    }

    async fn exec_single_host_cancellable(
        &self,
        server_id: &str,
        command: &str,
        token: &CancellationToken,
    ) -> AppResult<ot_ssh::ExecOutput> {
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
        self.event_bus.publish(BusEvent::AuditLogged(ot_core::models::AuditLogDto {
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

fn summarize_output(stdout: &str, exit_code: i32) -> String {
    let clean = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(2)
        .collect::<Vec<_>>()
        .join(" | ");
    if clean.is_empty() {
        format!("exit_code={exit_code}")
    } else {
        clean
    }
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
}
