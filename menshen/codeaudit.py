"""代码安全审计：静态扫描源码与配置（codeaudit.py）。

只读静态分析：不导入、不执行目标代码，不跟随符号链接，不扫描二进制大文件。
Python 使用 ``ast`` 做语义级匹配，JavaScript/TypeScript/Java/Shell 与配置/依赖文件
使用行级正则。检查 14 条规则：

    CODE-01 硬编码凭据/密钥（不回显原值）      CODE-08 模板注入/不安全 HTML 渲染
    CODE-02 命令注入/不安全执行（eval/exec）   CODE-09 调试模式/不安全配置
    CODE-03 SQL 注入（动态拼接/格式化）        CODE-10 日志泄露敏感字段
    CODE-04 不安全反序列化                     CODE-11 安全敏感场景使用弱随机数
    CODE-05 弱哈希/弱加密算法                  CODE-12 依赖未固定版本
    CODE-06 关闭 TLS 证书校验                  CODE-13 静默吞掉异常
    CODE-07 不安全归档解压/临时文件            CODE-14 动态导入/不安全反射

约定：
- 发现只记录 ``相对路径:行号``、规则说明与（必要时）变量名/字段名，**不记录**命中的
  密钥、口令或连接串原值；报告渲染还会再做 md_cell 转义与脱敏。
- 规则为启发式静态检查，存在误报/漏报；关键结论需人工复核。

CLI：
    python -m menshen.codeaudit <目标文件或目录> [--ledger out/audit/audit.db] [--out out/audit] [--json]
退出码：0=通过/需关注（WARN），1=不通过（FAIL），2=输入错误。
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .audit import (
    AuditDomain,
    AuditFinding,
    AuditInputError,
    AuditReport,
    cli_exit_code,
    finalize_report,
    new_audit_id,
    record_report,
    write_json,
    write_report,
)
from .models import Severity

_RULES: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "CODE-01",
        "secrets",
        "硬编码凭据/密钥",
        "移除源码与配置中的真实凭据，改用密钥管理服务或环境变量注入，并轮换已暴露的凭据。",
        "CWE-798",
    ),
    (
        "CODE-02",
        "command_injection",
        "命令注入/不安全执行",
        "避免拼接命令与 shell=True，改用参数数组调用并校验输入；禁止对不可信数据使用 eval/exec。",
        "CWE-78",
    ),
    (
        "CODE-03",
        "sql_injection",
        "SQL 注入",
        "使用参数化查询/预编译语句，禁止将变量拼接或格式化进 SQL 文本。",
        "CWE-89",
    ),
    (
        "CODE-04",
        "deserialization",
        "不安全反序列化",
        "禁止反序列化不可信数据；必须使用时改用 JSON 等安全格式或带白名单的安全加载器。",
        "CWE-502",
    ),
    (
        "CODE-05",
        "weak_crypto",
        "弱哈希/弱加密算法",
        "使用 SHA-256+ / AES-GCM 等强算法；口令存储使用 Argon2/bcrypt/PBKDF2 等慢哈希。",
        "CWE-327",
    ),
    (
        "CODE-06",
        "tls_validation",
        "关闭 TLS 证书校验",
        "删除 verify=False / rejectUnauthorized:false / CERT_NONE 等配置，使用受信 CA 校验服务端证书。",
        "CWE-295",
    ),
    (
        "CODE-07",
        "path_traversal",
        "不安全归档解压/临时文件",
        "解压前校验成员路径并使用安全过滤（tarfile filter）；临时文件改用 NamedTemporaryFile。",
        "CWE-22",
    ),
    (
        "CODE-08",
        "template_injection",
        "模板注入/不安全 HTML 渲染",
        "禁止将用户输入作为模板字符串渲染；输出 HTML 前做转义或使用自动转义模板与 CSP。",
        "CWE-1336",
    ),
    (
        "CODE-09",
        "debug_config",
        "调试模式/不安全配置",
        "生产环境关闭调试模式与调试开关，通过环境隔离的配置管理。",
        "CWE-489",
    ),
    (
        "CODE-10",
        "log_leak",
        "日志泄露敏感字段",
        "日志与打印语句禁止输出口令、令牌、Cookie 等敏感字段，必要时脱敏或仅记录标识。",
        "CWE-532",
    ),
    (
        "CODE-11",
        "weak_random",
        "安全敏感场景使用弱随机数",
        "令牌、口令、会话、盐值等安全敏感值改用 secrets / os.urandom 生成。",
        "CWE-330",
    ),
    (
        "CODE-12",
        "dependencies",
        "依赖未固定版本",
        "依赖清单使用精确版本（==）并配合哈希锁定，避免构建结果漂移与供应链风险。",
        "CWE-1104",
    ),
    (
        "CODE-13",
        "error_handling",
        "静默吞掉异常",
        "禁止空的 except: pass；至少记录日志并处理已知异常类型，避免掩盖安全事件。",
        "CWE-703",
    ),
    (
        "CODE-14",
        "dynamic_import",
        "动态导入/不安全反射",
        "动态导入的模块名应来自固定白名单，禁止直接使用外部输入。",
        "CWE-470",
    ),
)
RULE_MAP: dict[str, tuple[str, str, str, str, str]] = {rule[0]: rule for rule in _RULES}

PY_SUFFIXES = frozenset({".py"})
JS_SUFFIXES = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
OTHER_CODE_SUFFIXES = frozenset(
    {".java", ".go", ".rb", ".php", ".sh", ".bash", ".zsh", ".ps1", ".sql", ".kt", ".kts", ".cs", ".c", ".h", ".cpp", ".hpp", ".swift", ".scala"}
)
CONFIG_SUFFIXES = frozenset({".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".properties", ".xml", ".env"})
TEXT_EXTRA_NAMES = frozenset({"dockerfile", "makefile"})

# 凭据识别模式：在运行时拼接敏感字面量，源码中保留完整模式但不出现真实凭据
_SECRET_HEADER_RE = re.compile(r"-----BEGIN " + r"(?:[A-Z ]+ )?" + r"PRIVATE KEY-----")
_CLOUD_AK_RE = re.compile(r"\bAKIA" + r"[0-9A-Z]{16}\b")
_SK_TOKEN_RE = re.compile(r"\bsk-" + r"[A-Za-z0-9]{20,}")
_GHP_TOKEN_RE = re.compile(r"\bghp_" + r"[A-Za-z0-9]{30,}")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+" + r"[A-Za-z0-9._\-]{20,}")
_URL_CRED_RE = re.compile(r"://[^/\s:@\"']+:[^/\s:@\"']+@")
_SECRET_ASSIGN_RE = re.compile(r"""(?i)["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*[:=]\s*["']([^"'\n]{8,})["']""")
_CRED_NAME_RE = re.compile(
    r"(?i)(?:^|_)(?:password|passwd|secret|token|api_?key|access_?key|auth_?token|private_?key|client_?secret|credential|credentials|secret_?key)(?:$|_)"
)
_SECRET_UNQUOTED_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*([A-Za-z0-9_\-./+]{12,})\s*$"
)
_PLACEHOLDER_HINTS = (
    "example",
    "changeme",
    "change-me",
    "placeholder",
    "your_",
    "your-",
    "<",
    ">",
    "${",
    "$(",
    "{{",
    "}}",
    "xxx",
    "***",
    "dummy",
    "sample",
    "redacted",
    "todo",
    "fixme",
    "os.environ",
    "getenv",
    "process.env",
    "env[",
    "settings.",
    "config.",
)
_PLACEHOLDER_EXACT = frozenset({"none", "null", "true", "false", "password", "secret", "token", "12345678", "123456789", "000000", "00000000", "abcdefgh"})

_DEBUG_RE = re.compile(r"(?im)^\s*(?:export\s+)?(?:DEBUG|FLASK_DEBUG|APP_DEBUG|DJANGO_DEBUG|debug)\s*[:=]\s*['\"]?(?:true|1|yes|on)['\"]?\s*$")
_REJECT_UNAUTH_RE = re.compile(r"(?i)rejectUnauthorized\s*:\s*false")
_NODE_TLS_RE = re.compile(r"(?i)NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0")
_CURL_INSECURE_RE = re.compile(r"(?i)\bcurl\b[^\n]*(?:--insecure|\s-k(?:\s|$))")
_CHILD_PROC_EXEC_RE = re.compile(r"\bchild_process\.(?:exec|execSync)\s*\(")
_EXEC_SYNC_RE = re.compile(r"(?<![\w.])execSync\s*\(")
_JAVA_RUNTIME_EXEC_RE = re.compile(r"\bRuntime\.getRuntime\(\)\.exec\s*\(")
_JS_SQL_TEMPLATE_RE = re.compile(r"(?i)\b(?:query|execute|exec)\s*\(\s*`[^`]*\$\{")
_JS_XSS_PATTERNS: tuple[tuple[re.Pattern[str], str, Severity], ...] = (
    (re.compile(r"dangerouslySetInnerHTML"), "dangerouslySetInnerHTML 渲染未净化 HTML", Severity.MEDIUM),
    (re.compile(r"\.innerHTML\s*="), "直接给 innerHTML 赋值（存在 XSS 风险）", Severity.MEDIUM),
    (re.compile(r"\bdocument\.write\s*\("), "document.write 写入动态内容（存在 XSS 风险）", Severity.MEDIUM),
)

_SENSITIVE_LOG_RE = re.compile(
    r"(?i)(?:^|_)(?:password|passwd|secret|credential|credentials|authorization|cookie|apikey|api_key|accesskey|access_key|"
    r"privatekey|private_key|sessionid|session_id|token|accesstoken|authtoken|refreshtoken|sessiontoken)(?:$|_)"
)
_SENSITIVE_RANDOM_RE = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:token|secret|password|passwd|session|nonce|salt|otp|verify|reset|csrf|key|auth)(?:$|[^a-z0-9])"
)
_RANDOM_FUNCS = frozenset({"random", "randint", "randrange", "choice", "choices", "sample", "uniform", "getrandbits", "randbytes"})
_LOG_METHODS = frozenset({"debug", "info", "warning", "warn", "error", "exception", "critical"})
_SUBPROCESS_FUNCS = frozenset({"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"})


@dataclass(frozen=True)
class CodeAuditPolicy:
    """代码审计扫描上限与排除目录（非法取值直接 ValueError）。"""

    max_file_bytes: int = 2_000_000
    max_files: int = 5000
    max_findings: int = 1000
    excluded_dirs: tuple[str, ...] = (
        "__pycache__",
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
        ".idea",
    )

    def __post_init__(self) -> None:
        for name in ("max_file_bytes", "max_files", "max_findings"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} 必须为正整数")
        if isinstance(self.excluded_dirs, str) or not all(isinstance(item, str) and item for item in self.excluded_dirs):
            raise ValueError("excluded_dirs 必须为非空字符串元组")
        object.__setattr__(self, "excluded_dirs", tuple(self.excluded_dirs))


def _clean(value: Any, limit: int = 120) -> str:
    if value is None:
        return ""
    return re.sub(r"\s+", " ", str(value)).strip()[:limit]


@dataclass
class _Ctx:
    findings: list[AuditFinding] = field(default_factory=list)
    rules_checked: set[str] = field(default_factory=set)
    skipped: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    scanned: dict[str, Any] = field(default_factory=dict)
    seen: set[tuple[str, str, str]] = field(default_factory=set)
    full: bool = False
    max_findings: int = 1000

    def add(
        self,
        rule_id: str,
        target: str,
        message: str,
        *,
        severity: Severity = Severity.MEDIUM,
        needs_manual: bool = False,
        cwe: str | None = None,
        evidence_ref: str | None = None,
    ) -> None:
        _, category, title, remediation, default_cwe = RULE_MAP[rule_id]
        key = (rule_id, target, message)
        if key in self.seen:
            return
        if len(self.findings) >= self.max_findings:
            self.full = True
            return
        self.seen.add(key)
        self.findings.append(
            AuditFinding(
                rule_id=rule_id,
                domain=AuditDomain.CODE,
                category=category,
                title=title,
                severity=severity,
                target=_clean(target, 160),
                message=_clean(message, 400),
                remediation=remediation,
                cwe=cwe or default_cwe,
                evidence_ref=_clean(evidence_ref or target, 160),
                needs_manual=needs_manual,
            )
        )
        self.rules_checked.add(rule_id)

    def mark(self, rule_id: str) -> None:
        self.rules_checked.add(rule_id)

    def skip(self, rule_id: str, reason: str) -> None:
        if rule_id not in self.rules_checked:
            self.skipped.setdefault(rule_id, _clean(reason, 160))

    def note(self, text: str) -> None:
        cleaned = _clean(text, 240)
        if cleaned and cleaned not in self.notes:
            self.notes.append(cleaned)


def _is_scannable(path: Path) -> bool:
    name = path.name.lower()
    suffix = path.suffix.lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        return True
    if name.startswith(".env"):
        return True
    if name in TEXT_EXTRA_NAMES:
        return True
    return suffix in PY_SUFFIXES or suffix in JS_SUFFIXES or suffix in OTHER_CODE_SUFFIXES or suffix in CONFIG_SUFFIXES


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if low in _PLACEHOLDER_EXACT:
        return True
    if any(hint in low for hint in _PLACEHOLDER_HINTS):
        return True
    if len(set(value)) < 4:
        return True
    return False


def _secret_hit(line: str, is_config: bool) -> tuple[str, str, int] | None:
    """返回 (类型, 变量名, 值长度)，不返回命中值本身。"""
    stripped = line.lstrip()
    if stripped.startswith(("#", "//", "/*", "*", "--")):
        return None
    match = _SECRET_HEADER_RE.search(line)
    if match:
        return "私钥 PEM 头", "-", len(match.group(0))
    match = _CLOUD_AK_RE.search(line)
    if match:
        return "云访问密钥 AK", "-", len(match.group(0))
    match = _SK_TOKEN_RE.search(line)
    if match:
        return "API 令牌（sk- 前缀）", "-", len(match.group(0))
    match = _GHP_TOKEN_RE.search(line)
    if match:
        return "代码托管令牌（ghp_ 前缀）", "-", len(match.group(0))
    match = _BEARER_RE.search(line)
    if match:
        return "硬编码 Bearer 凭据", "-", len(match.group(0))
    match = _URL_CRED_RE.search(line)
    if match and not _is_placeholder(match.group(0)):
        return "连接串内嵌凭据", "-", len(match.group(0))
    match = _SECRET_ASSIGN_RE.search(line)
    if match:
        name, value = match.group(1), match.group(2)
        if _CRED_NAME_RE.search(name) and not _is_placeholder(value):
            return "赋值硬编码凭据", name, len(value)
    if is_config and stripped and ("=" in line or ":" in line):
        match = _SECRET_UNQUOTED_RE.search(line)
        if match:
            name, value = match.group(1), match.group(2)
            if _CRED_NAME_RE.search(name) and not _is_placeholder(value):
                return "配置文件明文凭据", name, len(value)
    return None


def _scan_secrets(rel: str, lines: list[str], ctx: _Ctx, is_config: bool) -> None:
    for lineno, line in enumerate(lines, 1):
        if ctx.full:
            return
        if not line or len(line) > 20000:
            continue
        hit = _secret_hit(line, is_config)
        if hit is None:
            continue
        kind, name, length = hit
        target = f"{rel}:{lineno}"
        extra = f"，变量 {name}" if name and name != "-" else ""
        ctx.add(
            "CODE-01",
            target,
            f"疑似硬编码凭据（类型：{kind}{extra}，长度 {length}；值已隐藏）",
            severity=Severity.HIGH,
        )


def _dotted_name(node: ast.AST | None) -> str:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return ""


def _const_is(node: ast.AST | None, value: bool) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _keyword(node: ast.Call, name: str) -> ast.keyword | None:
    for keyword in node.keywords:
        if keyword.arg == name:
            return keyword
    return None


def _is_dynamic_sql(arg: ast.AST) -> bool:
    if isinstance(arg, ast.JoinedStr):
        return any(isinstance(value, ast.FormattedValue) for value in arg.values)
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        if isinstance(arg.op, ast.Add):
            return not (isinstance(arg.left, ast.Constant) and isinstance(arg.right, ast.Constant))
        return True
    if isinstance(arg, ast.Call):
        func = arg.func
        if isinstance(func, ast.Attribute) and func.attr == "format":
            return True
    return False


_SAFE_LOG_WRAPPERS = frozenset({"bool", "len", "type", "isinstance", "hasattr", "id"})


def _sensitive_identifiers(node: ast.AST) -> list[str]:
    found: list[str] = []

    def walk(current: ast.AST) -> None:
        if isinstance(current, ast.Call) and _dotted_name(current.func) in _SAFE_LOG_WRAPPERS:
            return
        candidate = ""
        if isinstance(current, ast.Name):
            candidate = current.id
        elif isinstance(current, ast.Attribute):
            candidate = current.attr
        if candidate and _SENSITIVE_LOG_RE.search(candidate) and candidate not in found:
            found.append(candidate)
        for child in ast.iter_child_nodes(current):
            walk(child)

    walk(node)
    return found


def _weak_crypto_label(name: str) -> str:
    if name == "ssl.wrap_socket":
        return "ssl.wrap_socket（已废弃、无法保证最低 TLS 版本）"
    lowered = name.lower()
    for marker in ("des.new", "des3.new", "tripledes.new", "arc4.new", "arc2.new", "blowfish.new", "idea.new", "cast.new"):
        if lowered.endswith(marker):
            return f"{name}（弱分组/流密码）"
    for marker in ("algorithms.tripledes", "algorithms.arc4", "algorithms.idea", "algorithms.blowfish", "algorithms.cast5", "algorithms.seed"):
        if lowered.endswith(marker):
            return f"{name}（弱加密算法）"
    return ""


class _PyVisitor(ast.NodeVisitor):
    def __init__(self, rel: str, ctx: _Ctx):
        self.rel = rel
        self.ctx = ctx
        self._func_stack: list[str] = []

    def _add(self, rule_id: str, node: ast.AST, message: str, severity: Severity, cwe: str | None = None) -> None:
        lineno = getattr(node, "lineno", 0)
        self.ctx.add(rule_id, f"{self.rel}:{lineno}", message, severity=severity, cwe=cwe)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        value = node.value
        if isinstance(value, ast.Call):
            name = _dotted_name(value.func)
            if name.startswith("random.") and name.rsplit(".", 1)[-1] in _RANDOM_FUNCS:
                targets: list[str] = []
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        targets.append(target.id)
                    elif isinstance(target, ast.Attribute):
                        targets.append(target.attr)
                current_func = self._func_stack[-1] if self._func_stack else ""
                context = " ".join(targets + [current_func])
                if _SENSITIVE_RANDOM_RE.search(context):
                    self._add(
                        "CODE-11",
                        node,
                        f"安全敏感值使用非密码学随机源 {name}（上下文：{context[:60]}）",
                        Severity.MEDIUM,
                    )
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:  # noqa: N802
        body = node.body
        silent = all(
            isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis)
            for stmt in body
        )
        if silent:
            exc_type = _dotted_name(node.type) or "bare except"
            self._add("CODE-13", node, f"异常被静默吞掉（except {exc_type}: pass）", Severity.LOW)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:  # noqa: N802
        if node.attr == "CERT_NONE" and _dotted_name(node.value) == "ssl":
            self._add("CODE-06", node, "使用 ssl.CERT_NONE 关闭证书校验", Severity.HIGH)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        name = _dotted_name(node.func)
        if isinstance(node.func, ast.Attribute):
            last = node.func.attr
        elif isinstance(node.func, ast.Name):
            last = node.func.id
        else:
            last = ""
        args = node.args

        # CODE-02 命令注入/不安全执行
        shell = _keyword(node, "shell")
        if shell is not None and _const_is(shell.value, True) and (
            name in _SUBPROCESS_FUNCS or last in {"run", "call", "check_call", "check_output", "Popen"}
        ):
            self._add("CODE-02", node, f"调用 {name or last} 时启用 shell=True，存在命令注入风险", Severity.HIGH)
        elif name in {"os.system", "os.popen"} or name.startswith("os.spawn"):
            self._add("CODE-02", node, f"调用 {name} 执行系统命令，存在命令注入风险", Severity.HIGH)
        elif name in {"eval", "exec"}:
            self._add("CODE-02", node, f"调用 {name} 动态执行代码，存在代码注入风险", Severity.HIGH, "CWE-95")

        # CODE-03 SQL 注入
        if last in {"execute", "executemany", "executescript", "raw", "query", "execute_sql"} and args and _is_dynamic_sql(args[0]):
            self._add("CODE-03", node, "SQL 语句通过字符串拼接/格式化构造，存在注入风险", Severity.HIGH)

        # CODE-04 不安全反序列化
        if name in {
            "pickle.load",
            "pickle.loads",
            "cPickle.load",
            "cPickle.loads",
            "dill.load",
            "dill.loads",
            "marshal.loads",
            "jsonpickle.decode",
            "yaml.unsafe_load",
            "yaml.unsafe_load_all",
        }:
            self._add("CODE-04", node, f"使用不安全反序列化接口 {name}", Severity.HIGH)
        elif name in {"yaml.load", "yaml.load_all"}:
            loader = _keyword(node, "Loader")
            loader_name = _dotted_name(loader.value) if loader is not None else ""
            if not any(token in loader_name for token in ("SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader")):
                self._add("CODE-04", node, f"{name} 未指定安全 Loader（应使用 SafeLoader）", Severity.HIGH)

        # CODE-05 弱哈希/弱加密
        if name in {"hashlib.md5", "hashlib.sha1"}:
            self._add("CODE-05", node, f"使用弱哈希算法 {name}", Severity.MEDIUM)
        elif name == "hashlib.new" and args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str):
            if args[0].value.lower() in {"md5", "sha1"}:
                self._add("CODE-05", node, f"使用弱哈希算法 hashlib.new({args[0].value.lower()})", Severity.MEDIUM)
        else:
            label = _weak_crypto_label(name)
            if label:
                self._add("CODE-05", node, f"使用弱加密实现 {label}", Severity.MEDIUM)

        # CODE-06 关闭 TLS 校验
        verify = _keyword(node, "verify")
        if verify is not None and _const_is(verify.value, False):
            self._add("CODE-06", node, f"调用 {name or '函数'} 时设置 verify=False，禁用 TLS 证书校验", Severity.HIGH)
        if name == "ssl._create_unverified_context":
            self._add("CODE-06", node, "使用 ssl._create_unverified_context 关闭证书校验", Severity.HIGH)

        # CODE-07 归档解压/临时文件
        if last == "extractall":
            if _keyword(node, "filter") is None:
                self._add("CODE-07", node, f"{name or 'extractall'} 未指定 filter，存在路径穿越/覆盖风险", Severity.MEDIUM)
        if name == "tempfile.mktemp":
            self._add("CODE-07", node, "使用 tempfile.mktemp 存在竞态条件，应改用 NamedTemporaryFile", Severity.MEDIUM, "CWE-377")

        # CODE-08 模板注入
        if name == "render_template_string" or name.endswith(".render_template_string"):
            self._add("CODE-08", node, "使用 render_template_string 渲染字符串模板，存在模板注入风险", Severity.HIGH)

        # CODE-09 调试模式
        debug = _keyword(node, "debug")
        if debug is not None and _const_is(debug.value, True):
            self._add("CODE-09", node, f"调用 {name or '函数'} 时启用 debug=True", Severity.MEDIUM)

        # CODE-10 日志/打印敏感字段
        if name == "print" or (last in _LOG_METHODS and "log" in name.lower()):
            for arg in list(args) + [keyword.value for keyword in node.keywords]:
                identifiers = _sensitive_identifiers(arg)
                if identifiers:
                    self._add("CODE-10", node, f"日志/打印语句可能输出敏感字段（{identifiers[0]}）", Severity.MEDIUM)
                    break

        # CODE-14 动态导入
        if name in {"__import__", "importlib.import_module"} and args and not isinstance(args[0], ast.Constant):
            self._add("CODE-14", node, f"{name} 的模块名不是字面量，存在动态导入风险", Severity.MEDIUM)

        self.generic_visit(node)


def _analyze_python(rel: str, text: str, ctx: _Ctx) -> None:
    try:
        tree = ast.parse(text, filename=rel)
    except (SyntaxError, ValueError) as exc:
        lineno = getattr(exc, "lineno", None)
        detail = f"第 {lineno} 行" if isinstance(lineno, int) else "未知行"
        ctx.note(f"跳过语法错误文件：{rel}（{detail}）")
        ctx.scanned["syntax_errors"] = ctx.scanned.get("syntax_errors", 0) + 1
        return
    _PyVisitor(rel, ctx).visit(tree)


_JS_REQUIRE_ALIAS_RE = re.compile(
    r"""(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*["']child_process["']\s*\)|import\s+([A-Za-z_$][\w$]*)\s+from\s+["']child_process["']"""
)
_JS_DESTRUCT_EXEC_RE = re.compile(r"""\{\s*[^}]*\bexec(?:Sync)?\b[^}]*\}\s*=\s*require\(\s*["']child_process["']\s*\)""")


def _scan_non_python(rel: str, suffix: str, lines: list[str], ctx: _Ctx) -> None:
    exec_aliases: set[str] = set()
    destructured_exec = False
    if suffix in JS_SUFFIXES:
        for line in lines:
            match = _JS_REQUIRE_ALIAS_RE.search(line)
            if match:
                exec_aliases.add(match.group(1) or match.group(2))
            if _JS_DESTRUCT_EXEC_RE.search(line):
                destructured_exec = True
    for lineno, line in enumerate(lines, 1):
        if ctx.full:
            return
        if not line or len(line) > 20000:
            continue
        target = f"{rel}:{lineno}"
        if suffix in JS_SUFFIXES:
            alias_hit = any(
                re.search(r"\b" + re.escape(alias) + r"\.(?:exec|execSync)\s*\(", line) for alias in exec_aliases
            )
            if destructured_exec and re.search(r"(?<![\w.])(?:exec|execSync)\s*\(", line) and not _JS_DESTRUCT_EXEC_RE.search(line):
                alias_hit = True
            if _CHILD_PROC_EXEC_RE.search(line) or _EXEC_SYNC_RE.search(line) or alias_hit:
                ctx.add("CODE-02", target, "Node.js 使用 exec/execSync 执行命令，存在命令注入风险", severity=Severity.HIGH)
            if _JS_SQL_TEMPLATE_RE.search(line):
                ctx.add("CODE-03", target, "SQL 语句使用模板字符串插值构造，存在注入风险", severity=Severity.HIGH)
            if _REJECT_UNAUTH_RE.search(line) or _NODE_TLS_RE.search(line):
                ctx.add("CODE-06", target, "禁用 Node.js TLS 证书校验（rejectUnauthorized=false）", severity=Severity.HIGH)
            for pattern, message, severity in _JS_XSS_PATTERNS:
                if pattern.search(line):
                    ctx.add("CODE-08", target, message, severity=severity)
                    break
        elif suffix == ".java":
            if _JAVA_RUNTIME_EXEC_RE.search(line):
                ctx.add("CODE-02", target, "Java Runtime.exec 执行外部命令，存在命令注入风险", severity=Severity.HIGH)
        elif suffix in {".sh", ".bash", ".zsh"}:
            if _CURL_INSECURE_RE.search(line):
                ctx.add("CODE-06", target, "curl 使用 -k/--insecure 跳过证书校验", severity=Severity.MEDIUM)
        if suffix in CONFIG_SUFFIXES or suffix in PY_SUFFIXES or suffix in JS_SUFFIXES or suffix in OTHER_CODE_SUFFIXES:
            if _DEBUG_RE.search(line):
                ctx.add("CODE-09", target, "配置开启调试模式（debug=true/1）", severity=Severity.MEDIUM)


def _scan_requirements(rel: str, lines: list[str], ctx: _Ctx) -> None:
    unpinned = 0
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-", "git+", "http://", "https://")):
            continue
        line = line.split(" #", 1)[0].strip()
        if not line:
            continue
        # 去除环境标记后再判断版本锁定
        spec = line.split(";", 1)[0].strip()
        if "==" in spec and "*" not in spec.split("==", 1)[1]:
            continue
        unpinned += 1
    if unpinned:
        ctx.add(
            "CODE-12",
            rel,
            f"依赖清单中有 {unpinned} 个未固定版本的依赖（建议使用 == 精确锁定）",
            severity=Severity.LOW,
        )


def _iter_files(root: Path, policy: CodeAuditPolicy, ctx: _Ctx) -> list[tuple[Path, str]]:
    if root.is_file():
        return [(root, root.name)]
    files: list[tuple[Path, str]] = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            dirname
            for dirname in dirnames
            if dirname not in policy.excluded_dirs and not os.path.islink(os.path.join(dirpath, dirname))
        )
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            if full.is_symlink():
                ctx.scanned["skipped_symlinks"] = ctx.scanned.get("skipped_symlinks", 0) + 1
                continue
            if not _is_scannable(full):
                continue
            if len(files) >= policy.max_files:
                truncated = True
                break
            try:
                rel = full.relative_to(root).as_posix()
            except ValueError:
                rel = full.name
            files.append((full, rel))
        if truncated:
            break
    if truncated:
        ctx.note(f"文件数达到上限 {policy.max_files}，其余文件未扫描")
    return files


class CodeAuditor:
    """代码安全审计引擎（只读静态扫描 + 可选台账留痕）。"""

    role = "code_auditor"

    def __init__(self, policy: CodeAuditPolicy | None = None):
        self.policy = policy or CodeAuditPolicy()

    def audit(
        self,
        target: str | Path,
        *,
        subject: str | None = None,
        audit_id: str | None = None,
        ledger: Any = None,
        actor: str = "agent:code-auditor",
    ) -> AuditReport:
        root = Path(target)
        if not root.exists():
            raise AuditInputError("审计目标不存在")
        if root.is_file() and not _is_scannable(root):
            raise AuditInputError("不支持的文件类型（仅支持代码、配置与 requirements 依赖清单）")
        started = datetime.now()
        ctx = _Ctx(max_findings=self.policy.max_findings)
        files = _iter_files(root, self.policy, ctx)
        python_files = js_files = other_files = config_files = req_files = 0
        scanned_files = 0
        lines_scanned = 0
        skipped_large = skipped_binary = skipped_unreadable = 0
        for full, rel in files:
            if ctx.full:
                ctx.note("发现数量达到上限，后续文件未扫描")
                break
            name = full.name.lower()
            suffix = full.suffix.lower()
            is_req = name.startswith("requirements") and name.endswith(".txt")
            is_env = name.startswith(".env") or suffix == ".env"
            is_config = is_env or suffix in CONFIG_SUFFIXES or suffix in {".ini", ".conf", ".cfg", ".properties", ".yaml", ".yml", ".toml", ".json"}
            try:
                size = full.stat().st_size
            except OSError:
                skipped_unreadable += 1
                continue
            if size > self.policy.max_file_bytes:
                skipped_large += 1
                continue
            try:
                raw = full.read_bytes()
            except OSError:
                skipped_unreadable += 1
                continue
            if b"\x00" in raw[:2048]:
                skipped_binary += 1
                continue
            text = raw.decode("utf-8", errors="replace")
            lines = text.splitlines()
            scanned_files += 1
            lines_scanned += len(lines)
            if is_req:
                req_files += 1
                _scan_requirements(rel, lines, ctx)
                continue
            ctx.scanned["files_scanned"] = ctx.scanned.get("files_scanned", 0) + 1
            _scan_secrets(rel, lines, ctx, is_config=is_config and suffix not in PY_SUFFIXES and suffix not in JS_SUFFIXES)
            if suffix in PY_SUFFIXES:
                python_files += 1
                _analyze_python(rel, text, ctx)
            elif suffix in JS_SUFFIXES:
                js_files += 1
                _scan_non_python(rel, suffix, lines, ctx)
            elif suffix in OTHER_CODE_SUFFIXES:
                other_files += 1
                _scan_non_python(rel, suffix, lines, ctx)
            elif is_config:
                config_files += 1
                _scan_non_python(rel, suffix if suffix in CONFIG_SUFFIXES else ".env", lines, ctx)
            else:
                other_files += 1

        ctx.scanned["files_total"] = scanned_files
        ctx.scanned["lines_scanned"] = lines_scanned
        ctx.scanned["python_files"] = python_files
        ctx.scanned["js_ts_files"] = js_files
        ctx.scanned["other_code_files"] = other_files
        ctx.scanned["config_files"] = config_files
        ctx.scanned["requirements_files"] = req_files
        if skipped_large:
            ctx.note(f"跳过超过大小上限（{self.policy.max_file_bytes} 字节）的文件 {skipped_large} 个")
            ctx.scanned["skipped_large"] = skipped_large
        if skipped_binary:
            ctx.note(f"跳过二进制文件 {skipped_binary} 个")
            ctx.scanned["skipped_binary"] = skipped_binary
        if skipped_unreadable:
            ctx.note(f"跳过无法读取的文件 {skipped_unreadable} 个")
            ctx.scanned["skipped_unreadable"] = skipped_unreadable

        applicable = {
            "CODE-01": scanned_files - req_files > 0,
            "CODE-02": python_files > 0 or js_files > 0 or other_files > 0,
            "CODE-03": python_files > 0 or js_files > 0,
            "CODE-04": python_files > 0,
            "CODE-05": python_files > 0,
            "CODE-06": python_files > 0 or js_files > 0 or other_files > 0,
            "CODE-07": python_files > 0,
            "CODE-08": python_files > 0 or js_files > 0,
            "CODE-09": python_files > 0 or config_files > 0,
            "CODE-10": python_files > 0,
            "CODE-11": python_files > 0,
            "CODE-12": req_files > 0,
            "CODE-13": python_files > 0,
            "CODE-14": python_files > 0,
        }
        for rule_id, ok in applicable.items():
            if rule_id in ctx.rules_checked:
                continue
            if ok:
                ctx.mark(rule_id)
            else:
                ctx.skip(rule_id, "未发现该类可扫描文件（Python/JS/配置/依赖清单）")
        if scanned_files == 0 and not ctx.notes:
            ctx.note("目标中未发现可扫描的代码或配置文件")

        findings = list(ctx.findings)
        if len(findings) >= self.policy.max_findings:
            ctx.full = True
            if not any("发现数量达到上限" in note for note in ctx.notes):
                ctx.note(f"发现数量达到上限 {self.policy.max_findings}，后续结果已截断")
        reported_subject = _clean(subject or root.name or "代码目录", 160) or "代码目录"
        report = AuditReport(
            audit_id=audit_id or new_audit_id(AuditDomain.CODE, started),
            domain=AuditDomain.CODE,
            subject=reported_subject,
            started_at=started.isoformat(timespec="seconds"),
            finished_at=datetime.now().isoformat(timespec="seconds"),
            findings=findings,
            scanned=ctx.scanned,
            rules_checked=sorted(ctx.rules_checked),
            skipped_rules=ctx.skipped,
            notes=ctx.notes,
        )
        finalize_report(report)
        if ledger is not None:
            record_report(ledger, report, actor=actor)
        return report


def audit_code(target: str | Path, **kwargs: Any) -> AuditReport:
    return CodeAuditor().audit(target, **kwargs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m menshen.codeaudit", description="门神代码安全审计")
    parser.add_argument("target", help="待审计的源码文件或目录")
    parser.add_argument("--subject", help="覆盖审计对象名称")
    parser.add_argument("--ledger", default="out/audit/audit.db", help="台账数据库路径（默认 out/audit/audit.db）")
    parser.add_argument("--out", default="out/audit", help="报告输出目录（默认 out/audit）")
    parser.add_argument("--json", action="store_true", help="同时输出 JSON 结果到标准输出")
    parser.add_argument("--no-ledger", action="store_true", help="不写台账（仅本地试跑）")
    args = parser.parse_args(argv)
    try:
        ledger = None
        if not args.no_ledger:
            from .ledger import Ledger

            ledger = Ledger(args.ledger)
        report = CodeAuditor().audit(args.target, subject=args.subject, ledger=ledger)
        md_path = write_report(report, args.out)
        json_path = write_json(report, args.out)
        if ledger is not None:
            ledger.close()
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        else:
            counts = report.counts
            print(f"审计编号 {report.audit_id} 结论 {report.verdict.value}（{report.verdict.label}）")
            print(f"发现 {counts['total']} 项：critical {counts['critical']} / high {counts['high']} / medium {counts['medium']} / low {counts['low']}；待核实 {report.pending_verification} 项")
            print(f"报告：{md_path}")
            print(f"JSON：{json_path}")
        return cli_exit_code(report)
    except AuditInputError as exc:
        print(f"输入错误：{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
