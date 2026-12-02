//! AI Ops safety & orchestration subsystem for Wayline:
//! - `ast`: `tree-sitter-bash` Fail-Closed AST command risk classifier
//! - `provider`: Multi-model SSE streaming adapter + 128-bit nonce prompt-injection isolation
//! - `orchestrator`: `PendingPlanStore` (SHA-256 + 5-min TTL), audit logging, and `@全部主机` Canary executor

pub mod ast;
pub mod orchestrator;
pub mod provider;

pub use ast::{classify_bash_command, AstClassification};
pub use orchestrator::{AiOrchestrator, CancellationToken, PendingPlanStore};
pub use provider::{
    build_system_prompt, resolve_claude_endpoint, resolve_gemini_stream_endpoint,
    resolve_ollama_chat_endpoint, resolve_openai_chat_endpoint, resolve_openai_responses_endpoint,
    stream_chat_completion, stream_chat_completion_resolved, stream_chat_completion_with_history,
    stream_chat_completion_with_system, strip_ansi_and_truncate, wrap_untrusted_host_output,
    LlmProvider, HARDENED_SYSTEM_PROMPT,
};
