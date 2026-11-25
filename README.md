# OpenTruth Client

Next-generation **Network Acceleration, Cloud Host Management & AI DevOps Workspace** built with **Tauri 2.0 + Pure Rust Workspace + React 19 / TypeScript + `mihomo` kernel**.

---

## Architecture Overview

OpenTruth enforces a strict dependency DAG and five security invariants:

1. **Single Source of Truth (`ot-core`)**: All persistent configuration, routes, subscriptions, hosts, TOFU `known_hosts`, AI sessions, and append-only audit logs live in SQLite WAL (`ot-core`).
2. **Zero-Plaintext Credentials (`ot-sync`)**: SSH Ed25519 keys, subscription tokens, AI API keys, Cloudflare tokens, and E2EE master keys are stored exclusively in the OS Keyring (`opentruth.v1`); SQLite only holds opaque references.
3. **Minimal Privileged Daemon (`ot-daemon` + `ot-ipc-proto`)**: The UI/Tauri process runs unprivileged. Only `ot-daemon` touches TUN/system proxy/routing tables over a narrowed 6-method JSON-RPC 2.0 protocol (`4 MiB` framed UDS / Windows Named Pipe).
4. **AST-Gated AI Operations (`ot-ai` + `ot-ssh`)**: Every AI-proposed command is classified by `tree-sitter-bash` (`Forbidden` / `ReadOnly` / `Mutation`), verified via `plan_id` + `command_sha256` + TTL, and recorded in append-only `audit_logs`.
5. **Crash-Safe Network Rollback**: `ot-daemon` persists a pre-flight `net_snapshot.json` and runs an 8s heartbeat watchdog so crashes never leave broken system proxies or dead routes.

---

## Directory Map

```text
opentruth/
├── Cargo.toml                  # 8-member Rust workspace & pinned dependencies
├── crates/
│   ├── ot-ipc-proto/           # Zero-heavy-dep 4-byte BE framed JSON-RPC 2.0 protocol
│   ├── ot-core/                # AppError, DTOs (specta::Type), 11-table SQLite WAL, EventBus
│   ├── ot-net/                 # mihomo safe compiler, UDS/Pipe control client, probe & diagnostics
│   ├── ot-daemon/              # Minimal privileged TUN & watchdog daemon (depends only on ot-ipc-proto)
│   ├── ot-ssh/                 # russh pool, TOFU known_hosts, interactive PTY, 16KB ring buffer, 5-step deploy
│   ├── ot-ai/                  # tree-sitter-bash AST risk classifier, multi-model SSE, Canary circuit-breaker
│   └── ot-sync/                # OS Keyring vault + Argon2id / XChaCha20-Poly1305 snapshot sync
├── apps/
│   └── ot-app/
│       ├── src-tauri/          # Tauri 2 shell, IPC commands, tauri-specta bindings export, system tray
│       └── ui/                 # React 19 + TypeScript + Vite + Zustand + Radix + cmdk + xterm.js
└── scripts/
    └── setup-dev.ps1           # Windows developer bootstrap & environment readiness check
```

---

## Quickstart

### 1. Browser UI Preview (React 19 + Vite + In-Memory IPC Simulation)

No Rust toolchain is required to preview or develop the full UI:

```powershell
cd apps/ot-app/ui
bun install
bun run dev
```

Run TypeScript typechecking and production bundle verification:

```powershell
bun run typecheck
bun run build
```

### 2. Native Tauri 2 Desktop Build (Full Rust Backend)

Once **Rustup (stable MSVC)**, **Visual Studio C++ Build Tools**, and the **`mihomo` sidecar binary** are installed (see `scripts/setup-dev.ps1`):

```powershell
# Run automated setup check
pwsh -ExecutionPolicy Bypass -File scripts/setup-dev.ps1

# Verify all Rust crates & unit tests
cargo test --workspace

# Launch Tauri 2 desktop app with hot-reloading UI
cd apps/ot-app
cargo tauri dev
```
