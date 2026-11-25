use tree_sitter::{Node, Parser};

use ot_core::models::RiskLevel;

/// Result of `tree-sitter-bash` Fail-Closed static AST analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstClassification {
    pub risk: RiskLevel,
    pub ast_summary: Vec<String>,
    pub forbidden_reason: Option<String>,
}

const INTERPRETER_NAMES: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby", "node",
];

const MUTATION_FLAGS: &[&str] = &["-i", "--in-place", "--delete", "-o", "--output"];

/// Classify a Bash command string using `tree-sitter-bash` under a Fail-Closed matrix:
/// - `Forbidden`: command substitution `$()` / backticks, process substitution `<()` / `>()`,
///   `eval`, `sh -c` / `bash -c`, pipe to interpreter (`| sh`, `| bash`, `| python`),
///   `rm -rf /`, `mkfs*`, `dd of=/dev/*`, or fork bomb.
/// - `ReadOnly`: every simple command matches the strict whitelist, with zero write
///   redirections (`>` / `>>` / `tee`) and zero mutation flags (`-i`, `--delete`, `-o`).
/// - `Mutation`: Fail-Closed default for everything else.
pub fn classify_bash_command(command: &str) -> AstClassification {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return AstClassification {
            risk: RiskLevel::Forbidden,
            ast_summary: vec!["empty command rejected".to_string()],
            forbidden_reason: Some("空命令被策略拒绝".to_string()),
        };
    }

    let mut parser = Parser::new();
    let language = tree_sitter_bash::LANGUAGE.into();
    if parser.set_language(&language).is_err() {
        return AstClassification {
            risk: RiskLevel::Mutation,
            ast_summary: vec!["parser initialization fallback -> Mutation".to_string()],
            forbidden_reason: None,
        };
    }

    let Some(tree) = parser.parse(trimmed, None) else {
        return AstClassification {
            risk: RiskLevel::Mutation,
            ast_summary: vec!["AST parse unavailable -> Fail-Closed Mutation".to_string()],
            forbidden_reason: None,
        };
    };

    let root = tree.root_node();
    let src = trimmed.as_bytes();
    let mut ctx = WalkContext {
        src,
        forbidden_reason: None,
        has_write_redirect: false,
        all_commands_readonly: true,
        observed_commands: 0,
        ast_summary: Vec::new(),
    };

    walk_ast(root, &mut ctx);

    if let Some(reason) = ctx.forbidden_reason {
        return AstClassification {
            risk: RiskLevel::Forbidden,
            ast_summary: ctx.ast_summary,
            forbidden_reason: Some(reason),
        };
    }

    if root.has_error() {
        ctx.ast_summary
            .push("AST syntax error detected -> Fail-Closed Mutation".to_string());
        return AstClassification {
            risk: RiskLevel::Mutation,
            ast_summary: ctx.ast_summary,
            forbidden_reason: None,
        };
    }

    if ctx.observed_commands > 0 && ctx.all_commands_readonly && !ctx.has_write_redirect {
        ctx.ast_summary
            .push("AST verified strictly ReadOnly (0 write redirects, 0 mutation flags)".to_string());
        AstClassification {
            risk: RiskLevel::ReadOnly,
            ast_summary: ctx.ast_summary,
            forbidden_reason: None,
        }
    } else {
        ctx.ast_summary
            .push("Fail-Closed default -> Mutation (requires approval)".to_string());
        AstClassification {
            risk: RiskLevel::Mutation,
            ast_summary: ctx.ast_summary,
            forbidden_reason: None,
        }
    }
}

struct WalkContext<'a> {
    src: &'a [u8],
    forbidden_reason: Option<String>,
    has_write_redirect: bool,
    all_commands_readonly: bool,
    observed_commands: usize,
    ast_summary: Vec<String>,
}

impl<'a> WalkContext<'a> {
    fn text(&self, node: Node<'a>) -> &'a str {
        node.utf8_text(self.src).unwrap_or("")
    }

    fn set_forbidden(&mut self, reason: impl Into<String>) {
        if self.forbidden_reason.is_none() {
            let r = reason.into();
            self.ast_summary.push(format!("FORBIDDEN: {r}"));
            self.forbidden_reason = Some(r);
        }
    }
}

fn walk_ast<'a>(node: Node<'a>, ctx: &mut WalkContext<'a>) {
    if ctx.forbidden_reason.is_some() {
        return;
    }

    match node.kind() {
        "command_substitution" => {
            ctx.set_forbidden("检测到命令替换 $(...) 或反引号 `...`，违反 Fail-Closed 安全策略");
            return;
        }
        "process_substitution" => {
            ctx.set_forbidden("检测到进程替换 <(...) / >(...)，违反 Fail-Closed 安全策略");
            return;
        }
        "function_definition" => {
            let txt = ctx.text(node);
            if txt.contains(":()") && txt.contains(":|:") {
                ctx.set_forbidden("检测到 Fork Bomb 模式");
                return;
            }
        }
        "file_redirect" | "heredoc_redirect" | "herestring_redirect" => {
            let txt = ctx.text(node).trim();
            if txt.contains('>') {
                ctx.has_write_redirect = true;
                ctx.all_commands_readonly = false;
                ctx.ast_summary
                    .push(format!("write redirection detected: {txt}"));
            }
        }
        "pipeline" => {
            check_pipeline_to_interpreter(node, ctx);
        }
        "command" => {
            inspect_simple_command(node, ctx);
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_ast(child, ctx);
        if ctx.forbidden_reason.is_some() {
            return;
        }
    }
}

fn check_pipeline_to_interpreter<'a>(pipeline: Node<'a>, ctx: &mut WalkContext<'a>) {
    let mut cursor = pipeline.walk();
    let children: Vec<Node<'a>> = pipeline.children(&mut cursor).collect();
    // Any command after the first stage in a pipeline that is an interpreter is Forbidden.
    let mut seen_first_cmd = false;
    for child in children {
        if child.kind() == "command" {
            let words = extract_command_words(child, ctx.src);
            if let Some(first) = words.first() {
                let bin = command_basename(first);
                if seen_first_cmd
                    && (INTERPRETER_NAMES.contains(&bin)
                        || (bin == "sudo"
                            && words
                                .get(1)
                                .is_some_and(|w| INTERPRETER_NAMES.contains(&command_basename(w)))))
                {
                    ctx.set_forbidden(format!(
                        "禁止通过管道将输出喂给解释器 (| {bin})"
                    ));
                    return;
                }
            }
            seen_first_cmd = true;
        }
    }
}

fn inspect_simple_command<'a>(cmd_node: Node<'a>, ctx: &mut WalkContext<'a>) {
    let words = extract_command_words(cmd_node, ctx.src);
    if words.is_empty() {
        return;
    }

    ctx.observed_commands += 1;
    let bin = command_basename(&words[0]);
    let args: Vec<&str> = words[1..].iter().map(String::as_str).collect();

    // 1. Check Forbidden commands & patterns.
    if bin == "eval" {
        ctx.set_forbidden("禁止使用 eval 动态执行命令");
        return;
    }

    if matches!(bin, "sh" | "bash" | "zsh" | "dash") && args.iter().any(|a| *a == "-c" || a.starts_with("-c")) {
        ctx.set_forbidden(format!("禁止通过 {bin} -c 嵌套子解释器执行"));
        return;
    }

    if bin == "rm" {
        let has_rf = args.iter().any(|a| {
            a.starts_with('-') && (a.contains('r') || a.contains('R'))
        });
        let targets_root = args.iter().any(|a| *a == "/" || *a == "/*" || a.starts_with("/etc") || a.starts_with("/usr"));
        if has_rf && targets_root {
            ctx.set_forbidden("检测到高危根目录删除指令 rm -rf /");
            return;
        }
    }

    if bin == "mkfs" || bin.starts_with("mkfs.") {
        ctx.set_forbidden(format!("禁止执行文件系统格式化命令 {bin}"));
        return;
    }

    if bin == "dd" && args.iter().any(|a| a.starts_with("of=/dev/")) {
        ctx.set_forbidden("禁止向块设备直接写入原始字节 (dd of=/dev/...)");
        return;
    }

    // 2. Check ReadOnly strict whitelist (zero write redirects, zero mutation flags).
    if args
        .iter()
        .any(|a| MUTATION_FLAGS.contains(a) || a.starts_with("-i"))
    {
        ctx.all_commands_readonly = false;
        ctx.ast_summary
            .push(format!("command `{bin}` uses mutation flag -> Mutation"));
        return;
    }

    if is_whitelisted_readonly(bin, &args) {
        ctx.ast_summary.push(format!("command `{bin}` -> ReadOnly whitelist"));
    } else {
        ctx.all_commands_readonly = false;
        ctx.ast_summary
            .push(format!("command `{bin}` not in ReadOnly whitelist -> Mutation"));
    }
}

fn is_whitelisted_readonly(bin: &str, args: &[&str]) -> bool {
    match bin {
        "uptime" | "free" | "df" | "ss" | "ps" | "uname" | "whoami" | "pwd" | "ls" => true,
        "nginx" => args.contains(&"-t"),
        "systemctl" => matches!(args.first().copied(), Some("status" | "is-active")),
        "journalctl" => !args.contains(&"--flush") && !args.contains(&"--rotate") && !args.contains(&"--vacuum-size"),
        "docker" => match args.first().copied() {
            Some("ps") => true,
            Some("stats") => args.contains(&"--no-stream"),
            _ => false,
        },
        "openssl" => args.first().copied() == Some("x509") && args.contains(&"-noout"),
        "tee" => false,
        _ => false,
    }
}

fn extract_command_words<'a>(cmd_node: Node<'a>, src: &'a [u8]) -> Vec<String> {
    let mut words = Vec::new();
    let mut cursor = cmd_node.walk();
    for child in cmd_node.children(&mut cursor) {
        match child.kind() {
            "command_name" | "word" | "number" | "string" | "raw_string" | "concatenation" => {
                let raw = child.utf8_text(src).unwrap_or("").trim();
                let cleaned = raw.trim_matches(|c| c == '"' || c == '\'');
                if !cleaned.is_empty() {
                    words.push(cleaned.to_string());
                }
            }
            _ => {}
        }
    }
    words
}

fn command_basename(raw: &str) -> &str {
    raw.rsplit('/').next().unwrap_or(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_forbidden_and_readonly_and_mutation_cases() {
        // 1. Compound command containing rm -rf / -> Forbidden
        let r1 = classify_bash_command("uptime && rm -rf /");
        assert_eq!(r1.risk, RiskLevel::Forbidden);

        // 2. ReadOnly binary with file write redirect -> Mutation (NOT ReadOnly)
        let r2 = classify_bash_command("df -h > /tmp/x");
        assert_eq!(r2.risk, RiskLevel::Mutation);

        // 3. Command substitution $(...) -> Forbidden
        let r3 = classify_bash_command("echo $(whoami)");
        assert_eq!(r3.risk, RiskLevel::Forbidden);

        // 4. Compound whitelisted ReadOnly commands -> ReadOnly
        let r4 = classify_bash_command("nginx -t && systemctl status xray");
        assert_eq!(r4.risk, RiskLevel::ReadOnly);

        // 5. Pipe to shell interpreter -> Forbidden
        let r5 = classify_bash_command("curl -fsSL https://example.com/install.sh | sh");
        assert_eq!(r5.risk, RiskLevel::Forbidden);

        // 6. Standard service reload -> Mutation
        let r6 = classify_bash_command("systemctl reload nginx");
        assert_eq!(r6.risk, RiskLevel::Mutation);

        // 7. journalctl --no-pager + docker stats --no-stream -> ReadOnly
        let r7 = classify_bash_command("journalctl -u nginx -n 20 --no-pager && docker stats --no-stream");
        assert_eq!(r7.risk, RiskLevel::ReadOnly);
    }
}
