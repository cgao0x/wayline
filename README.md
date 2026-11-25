# OpenTruth

[![OpenTruth CI](https://github.com/cgao0x/opentruth/actions/workflows/ci.yml/badge.svg)](https://github.com/cgao0x/opentruth/actions/workflows/ci.yml)
![Tauri](https://img.shields.io/badge/Tauri-2.0-24C8DB?logo=tauri&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-Workspace-orange?logo=rust&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)

基于 **Tauri v2 + Rust Workspace + React 19 + Mihomo 内核** 的跨平台网络代理、云主机 SSH 运维与 AI 协同桌面工作台，原生支持 **Windows / Linux / macOS**。

---

## 核心功能

### 1. Mihomo 代理与分流 (`ot-net` + `LocalMihomoProcess`)
- **多源节点导入与安全编译**：支持 **HTTP/HTTPS 订阅链接**、**直接粘贴节点 URI**（`vless://`、`vmess://`、`trojan://`、`ss://` SIP002、`hy2://` / `hysteria2://`、`anytls://`）及 **Clash YAML**。解析器按严格白名单提取代理节点并剥离 `external-controller`、`script` 等危险顶层字段。
- **隔离控制器通信**：Windows 使用命名管道 `\\.\pipe\opentruth-mihomo`，Linux / macOS 使用应用数据目录下的用户级 Unix Domain Socket（`mihomo-runtime/mihomo.sock`），无需对外暴露 TCP 控制端口。
- **实时速率与流量治理**：基于 `/connections` 采样差值计算实时上下行速率与活跃连接，支持单域名策略覆写（`代理` / `直连` / `拦截`）、批量测速与四步网络诊断。
- **无痛系统代理切换与自动恢复**：开启连接前自动备份现有系统代理并在断开、窗口关闭、托盘退出或进程退出时自动还原（Windows `HKCU` + WinINet、Linux GNOME `gsettings` / KDE `kwriteconfig`、macOS `networksetup`）。规则编译默认采用离线安全的私有 CIDR 与常用域名直连，避免缺少 MMDB 时启动阻塞。

### 2. 云主机纳管与交互式终端 (`ot-ssh`)
- **多种鉴权方式**：基于 `russh` 异步连接池，支持 **SSH 密码认证**、**私钥 PEM 原文 / 本地私钥路径（如 `~/.ssh/id_ed25519`）**，以及 **macOS / Linux 本地 SSH Agent**。
- **两步 TOFU 安全接入**：首次接入强校验服务端公钥 `SHA-256` 指纹（记录到 `known_hosts`），敏感密码与私钥存入 OS Keyring；添加时执行真实连接与遥测采集，鉴权或连通失败会自动回滚清理。
- **内置交互式终端**：集成 `xterm.js` PTY 终端与 16 KB 环形输出缓冲，支持将终端末尾上下文一键附带给 AI 协同排查。

### 3. AST 护栏加持的 AI 运维助手 (`ot-ai`)
- **真实多模型直连**：支持 **Gemini**、**Claude**、**OpenAI 及兼容接口（可自定义 Base URL 与 Model ID，如 DeepSeek / OneAPI / NewAPI）** 以及 **本地 Ollama**，纯 SSE 流式输出（未配置 API Key 时明确提示，绝不返回离线伪造回复）。
- **命令语法树风控**：AI 返回的 ```bash 命令会先经 `tree-sitter-bash` AST 解析分类（`Forbidden` / `ReadOnly` / `Mutation`），结合 `plan_id + command_sha256 + 5 分钟 TTL` 强审批校验；不可信终端输出经 128-bit 随机 nonce 标签隔离，所有执行结果写入只追加审计表 `audit_logs`。

### 4. 安全存储与端到端同步 (`ot-core` + `ot-sync`)
- **零明文落盘**：API 密钥、订阅地址、SSH 密码/私钥、同步主密钥全部加密托管于系统钥匙串（OS Keyring），SQLite（WAL 模式 11 张表）仅保存不透明引用与业务元数据。
- **加密快照与防复活**：使用 `Argon2id + XChaCha20-Poly1305` 加密同步信封，并通过墓碑机制（`sync_tombstones`）防止已删除的订阅与节点在多端同步时复活。

---

## 跨平台支持矩阵

| 平台 | Mihomo 控制通道 | 默认代理接入与退出恢复 | SSH 认证方式 | GitHub Actions 自动构建 |
| --- | --- | --- | --- | --- |
| **Windows** | 命名管道 (`\\.\pipe\opentruth-mihomo`) | `HKCU` Internet Settings + `InternetSetOptionW` | 密码 / 私钥 PEM / 本地路径 | `windows-latest` |
| **Linux** | 用户目录 UDS (`mihomo-runtime/mihomo.sock`) | GNOME (`gsettings`) + KDE (`kwriteconfig5/6`) | 密码 / 私钥 / SSH Agent | `ubuntu-22.04` |
| **macOS** | 用户目录 UDS (`mihomo-runtime/mihomo.sock`) | `networksetup` (Web / SecureWeb / SOCKS) | 密码 / 私钥 / SSH Agent | `macos-latest` |

> **说明**：Linux 与 macOS 端代码和 CI 流水线已就绪；日常桌面代理模式以普通用户权限运行系统代理，如开启全局 TUN 模式需搭配对应内核权限 / `ot-daemon`。

---

## 架构与目录结构

```mermaid
flowchart LR
  UI["React 19 + TypeScript (xterm.js / Zustand)"] -->|tauri-specta IPC| App["ot-app (Tauri v2 Rust Shell)"]
  App --> Core["ot-core (SQLite WAL + EventBus)"]
  App --> Net["ot-net (YAML Compiler + Mihomo Client)"]
  App --> SSH["ot-ssh (russh Pool + TOFU + PTY)"]
  App --> AI["ot-ai (LLM SSE + tree-sitter-bash AST)"]
  App --> Sync["ot-sync (OS Keyring + Argon2id/XChaCha20)"]
  Net -->|Pipe / UDS| Mihomo["mihomo Core Binary"]
  App -.->|Optional TUN Watchdog| Daemon["ot-daemon (ot-ipc-proto)"]
```

```text
opentruth/
├── Cargo.toml                  # Rust Workspace 配置（8 个成员 crate）
├── .github/workflows/ci.yml    # Windows / Linux / macOS 三端 CI 测试与构建
├── crates/
│   ├── ot-ipc-proto/           # 轻量级 4-byte 帧定长 JSON-RPC 2.0 协议
│   ├── ot-core/                # 错误模型、DTO (specta::Type)、11 表 SQLite WAL、EventBus
│   ├── ot-net/                 # 订阅/URI 解析、Mihomo 白名单 YAML 编译器、Pipe/UDS 客户端、诊断
│   ├── ot-daemon/              # 最小特权 TUN 与系统网络看门狗守护进程
│   ├── ot-ssh/                 # russh 连接池、TOFU known_hosts、PTY 会话、遥测解析
│   ├── ot-ai/                  # tree-sitter-bash AST 风险分级、真实 LLM 流式调度与审批
│   └── ot-sync/                # OS Keyring 凭证库与 Argon2id/XChaCha20-Poly1305 同步快照
├── apps/ot-app/
│   ├── src-tauri/              # Tauri v2 主程序、IPC 命令注册、系统托盘与本地 Mihomo 生命周期
│   └── ui/                     # React 19 + TypeScript + Vite 前端工作台
└── scripts/setup-dev.ps1       # Windows 开发环境检查脚本
```

---

## 快速开始

### 前置依赖
- **前端工具链**：[Bun](https://bun.sh/)（或 Node.js + pnpm/npm）
- **Rust 工具链**：Rust `stable`（Windows 支持 GNU/MinGW 或 MSVC）
- **Linux 额外编译依赖**（Ubuntu / Debian）：
  ```bash
  sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libdbus-1-dev libssl-dev build-essential
  ```
- **Mihomo 内核**：从 [MetaCubeX/mihomo Releases](https://github.com/MetaCubeX/mihomo/releases) 下载对应平台的可执行文件（Windows 为 `mihomo.exe`，Linux/macOS 为 `mihomo`），放到与编译产物 `ot-app` 同级目录下，或加入系统 `PATH`。

### 1. 构建前端资源

```bash
cd apps/ot-app/ui
bun install
bun run typecheck
bun run build
```

> 若仅需在浏览器中快速预览 UI（内存模拟模式，不涉及真实代理内核与系统 Keyring），可直接运行 `bun run dev`。

### 2. 运行 Rust 单元测试

```bash
cargo test -p ot-ipc-proto -p ot-core -p ot-net -p ot-ai -p ot-ssh -p ot-sync
```

### 3. 编译桌面端 Release 版本

```bash
cargo build --release -p ot-app --features custom-protocol -p ot-daemon
```

编译完成后，输出二进制位于 `target/release/`（Windows 为 `ot-app.exe` 与 `ot-daemon.exe`，需确保同目录下放置 `mihomo.exe` 及 `WebView2Loader.dll`）。

---

## GitHub Actions 自动构建

每次向 `main` 分支推送代码时，[ci.yml](.github/workflows/ci.yml) 会自动执行前端类型检查、全套 Rust 单元测试，并在 `ubuntu-22.04`、`macos-latest` 与 `windows-latest` 上并行编译发布制品：
- `opentruth-linux-x86_64`
- `opentruth-macos-universal`
- `opentruth-windows-x86_64`

可直接前往仓库的 [Actions 页面](https://github.com/cgao0x/opentruth/actions) 下载对应平台的可执行文件。
