"""门神在线网关：把 17 条核心防火墙规则（及扩展语义规则）落到可运行的 HTTP 服务上。

定位
----
零外部依赖的 OpenAI 兼容对话网关（`POST /v1/chat/completions`），位于调用方与
上游模型之间，按 `Firewall` 的规则做输入侧、输出侧双向拦截，并把每次决策写入
同一哈希链台账（`FW_*` 事件；上游故障记 `GW_UPSTREAM_ERROR`）。
支持注入 `SqliteFirewallStore` 共享限流/统计，并默认把防火墙 canary 注入上游
系统提示（`inject_canary=False` 可关闭）。

请求处理链路
------------
1. 鉴权：`Authorization: Bearer <key>` 或 `X-API-Key: <key>` 映射到调用方；
   未知/缺失密钥以调用方 `unauthenticated` 进入防火墙，触发 `FW-AUTH-01` → 401。
2. 解析与 schema 校验：仅接受白名单字段与纯文本消息（`content` 为字符串），
   拒绝流式（`stream=true`）、多模态内容与未知字段；不合法 → 400。
3. 输入检查：把各条消息（含角色与可选 name 标签）拼成一段交 `fw.screen_input`，
   覆盖 `FW-IN-01~07`、`FW-RL-01`、`FW-SYS-01/02`；BLOCK → 403（限流 429），
   不调用上游；REDACT → 按消息用同一 `redact_text` 脱敏后转发。
4. 转发上游：内置离线回显模型（默认）或 `HttpUpstreamBackend`（`--upstream`）；
   上游异常/超时/畸形响应一律 fail-closed → 502/504，不返回未检查的内容。
5. 输出检查：对每个 `choices[].message.content` 交 `fw.screen_output`
   （复用输入侧 `request_id`），覆盖 `FW-OUT-01~06`；BLOCK 时该 choice 的
   content 为固定拒绝话术，REDACT 为脱敏文本，FLAG 原文放行并标记待复核。
6. 返回：OpenAI 兼容 JSON + `X-Menshen-*` 决策头 + `menshen` 摘要字段；
   不落原文、不落密钥、不回显命中片段。

管理接口（需 `X-Menshen-Admin: <admin_token>`，未配置时全部 404）
---------------------------------------------------------------
- `GET /healthz`：存活探针（无需鉴权，不含敏感信息）
- `GET /admin/stats`：网关计数 + 防火墙统计 + 台账事件数/链头
- `GET /admin/ledger/verify`：`ledger.verify_all()` 校验事件链与全部案件快照
- `GET /metrics`：Prometheus 文本格式计数

已知边界
--------
无 TLS（部署在反向代理/服务网格后）；HTTP 层不支持流式与多模态（底层 Firewall 已提供
`open_stream`/`screen_multimodal`，网关暂未暴露）；默认限流与统计在进程内，可经
`firewall_store`/`--firewall-store` 接入 SQLite 共享存储；只有单进程单连接（写台账经
网关锁串行化）；上游为 HTTP 同步调用；不实现工具调用/函数调用；网关不自动升级
审计案件（可在外层用决策头后调用 `Firewall.escalate`，或直接在 `Firewall` 上配置
`auto_escalate_actions` 与 `gatekeeper`）；管理令牌只支持单一共享令牌。
"""
from __future__ import annotations

import argparse
import hmac
import json
import math
import os
import re
import sys
import threading
import time
import types
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from .firewall import (
    DEFAULT_MAX_INPUT_CHARS,
    DEFAULT_MAX_OUTPUT_CHARS,
    DEFAULT_MAX_REQUESTS_PER_MINUTE,
    DEFAULT_RATE_WINDOW_SECONDS,
    Firewall,
    FirewallAction,
    FirewallDecision,
    FirewallPolicy,
)
from .ledger import Ledger
from .redact import redact_text

GATEWAY_VERSION = "1.0"
SERVICE_NAME = "menshen-gateway"

UNAUTHENTICATED_CALLER = "unauthenticated"
MIN_API_KEY_LENGTH = 8
MIN_ADMIN_TOKEN_LENGTH = 8
DEFAULT_MAX_REQUEST_BYTES = 512 * 1024
DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_MESSAGES = 100
MAX_CHOICES = 8
MAX_MODEL_CHARS = 128
MAX_NAME_CHARS = 64
MAX_STOP_ITEMS = 4
MAX_STOP_CHARS = 128
MAX_TOKENS_LIMIT = 32_768
DEFAULT_MODEL = "menshen-offline"

ALLOWED_ROLES = frozenset({"system", "developer", "user", "assistant", "tool"})
ALLOWED_BODY_FIELDS = frozenset(
    {
        "model",
        "messages",
        "stream",
        "temperature",
        "top_p",
        "max_tokens",
        "presence_penalty",
        "frequency_penalty",
        "stop",
        "seed",
    }
)
ALLOWED_MESSAGE_FIELDS = frozenset({"role", "content", "name"})
FORWARD_PARAM_FIELDS = ("temperature", "top_p", "max_tokens", "presence_penalty", "frequency_penalty", "stop", "seed")


class UpstreamError(RuntimeError):
    """上游模型调用失败（HTTP 非 200、连接失败等）。"""


class UpstreamTimeout(UpstreamError):
    """上游模型调用超时。"""


class UpstreamProtocolError(UpstreamError):
    """上游响应格式不满足预期（缺 choices/content、含工具调用等）。"""


class _BadRequest(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GatewayConfig:
    """网关配置。构造时校验，非法取值抛 ValueError。

    `api_keys` 为 `{API Key: 调用方标识}` 映射，至少配置一个；调用方的白名单会
    同步写入防火墙策略（`allowed_callers`），因此 `FW-AUTH-01` 始终生效。
    """

    api_keys: Mapping[str, str]
    host: str = "127.0.0.1"
    port: int = 8787
    default_model: str = DEFAULT_MODEL
    upstream_url: str = ""
    upstream_api_key: str = ""
    upstream_timeout: float = 30.0
    max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES
    admin_token: str = ""
    firewall_policy: FirewallPolicy = field(default_factory=FirewallPolicy)
    access_log: bool = False
    firewall_store: Any = None
    inject_canary: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.api_keys, Mapping) or not self.api_keys:
            raise ValueError("api_keys 不能为空：至少配置一个调用方 API Key")
        keys: dict[str, str] = {}
        for raw_key, raw_caller in self.api_keys.items():
            if not isinstance(raw_key, str) or not isinstance(raw_caller, str):
                raise ValueError("api_keys 的键和值必须为字符串")
            key = raw_key.strip()
            caller = raw_caller.strip()
            if len(key) < MIN_API_KEY_LENGTH:
                raise ValueError(f"API Key 长度不得少于 {MIN_API_KEY_LENGTH} 个字符")
            if not caller or len(caller) > 120:
                raise ValueError("调用方名称须为 1~120 个字符")
            if caller == UNAUTHENTICATED_CALLER:
                raise ValueError("调用方名称不能使用保留值 unauthenticated")
            if key in keys:
                raise ValueError("API Key 重复")
            keys[key] = caller
        object.__setattr__(self, "api_keys", types.MappingProxyType(keys))

        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("host 不能为空")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 0 <= self.port <= 65535:
            raise ValueError("port 必须为 0~65535 的整数")
        if not isinstance(self.default_model, str) or not self.default_model.strip() or len(self.default_model) > MAX_MODEL_CHARS:
            raise ValueError(f"default_model 须为 1~{MAX_MODEL_CHARS} 字符的非空字符串")

        if self.upstream_url:
            if not isinstance(self.upstream_url, str):
                raise ValueError("upstream_url 必须为字符串")
            parsed = urllib.parse.urlsplit(self.upstream_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError("upstream_url 必须为 http(s):// 开头的完整 URL")
            if parsed.username or parsed.password:
                raise ValueError("upstream_url 不应内嵌凭据，请使用独立的上游密钥配置")
        if not isinstance(self.upstream_api_key, str):
            raise ValueError("upstream_api_key 必须为字符串")
        if self.upstream_api_key and not self.upstream_url:
            raise ValueError("配置了 upstream_api_key 但未配置 upstream_url")
        if (
            isinstance(self.upstream_timeout, bool)
            or not isinstance(self.upstream_timeout, (int, float))
            or not math.isfinite(float(self.upstream_timeout))
            or self.upstream_timeout <= 0
        ):
            raise ValueError("upstream_timeout 必须为正数")
        if (
            isinstance(self.max_request_bytes, bool)
            or not isinstance(self.max_request_bytes, int)
            or not 256 <= self.max_request_bytes <= 16 * 1024 * 1024
        ):
            raise ValueError("max_request_bytes 必须为 256~16777216 的整数")
        if not isinstance(self.admin_token, str):
            raise ValueError("admin_token 必须为字符串")
        if self.admin_token and len(self.admin_token) < MIN_ADMIN_TOKEN_LENGTH:
            raise ValueError(f"admin_token 若非空不得少于 {MIN_ADMIN_TOKEN_LENGTH} 个字符")
        if not isinstance(self.firewall_policy, FirewallPolicy):
            raise ValueError("firewall_policy 必须为 FirewallPolicy")
        if not isinstance(self.access_log, bool):
            raise ValueError("access_log 必须为布尔值")
        if not isinstance(self.inject_canary, bool):
            raise ValueError("inject_canary 必须为布尔值")
        if self.firewall_store is not None:
            for attr in ("rate_check", "record", "snapshot"):
                if not callable(getattr(self.firewall_store, attr, None)):
                    raise ValueError("firewall_store 需提供 rate_check/record/snapshot 接口")


# ---------------------------------------------------------------------------
# 上游模型后端
# ---------------------------------------------------------------------------


class OfflineEchoBackend:
    """离线回显模型：不访问网络，演示/测试用。"""

    name = "offline-echo"

    def __init__(self, model: str = DEFAULT_MODEL):
        self.model = model

    def complete(self, payload: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]:
        del timeout
        messages = payload.get("messages") if isinstance(payload.get("messages"), list) else []
        prompt_chars = 0
        last_user = ""
        for item in messages:
            if not isinstance(item, dict):
                continue
            content = item.get("content")
            if isinstance(content, str):
                prompt_chars += len(content)
                if item.get("role") == "user":
                    last_user = content
        snippet = last_user[:200]
        if snippet:
            reply = f"【离线回显模型】已收到 {len(messages)} 条消息。最后一条用户内容：{snippet}"
        else:
            reply = f"【离线回显模型】已收到 {len(messages)} 条消息。"
        prompt_tokens = max(1, prompt_chars // 4)
        completion_tokens = max(1, len(reply) // 4)
        return {
            "id": "chatcmpl-offline",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": str(payload.get("model") or self.model),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
            },
        }


class HttpUpstreamBackend:
    """OpenAI 兼容上游：把已通过输入检查的请求 POST 到 `url`。

    仅把上游 HTTP 状态与异常类型转成内部异常，不把上游错误响应体透传给调用方
    （避免未检查的文本绕过输出防火墙）。
    """

    name = "http-upstream"

    def __init__(self, url: str, *, api_key: str = "", max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("upstream_url 必须为 http(s):// 开头的完整 URL")
        if parsed.username or parsed.password:
            raise ValueError("upstream_url 不应内嵌凭据")
        if not isinstance(max_response_bytes, int) or isinstance(max_response_bytes, bool) or max_response_bytes <= 0:
            raise ValueError("max_response_bytes 必须为正整数")
        self.url = url
        self.api_key = api_key
        self.max_response_bytes = max_response_bytes

    def complete(self, payload: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json; charset=utf-8", "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        request = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = getattr(response, "status", 200)
                raw = response.read(self.max_response_bytes + 1)
        except urllib.error.HTTPError as exc:
            raise UpstreamError(f"上游返回 HTTP {exc.code}") from None
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise UpstreamTimeout("上游模型超时") from None
            raise UpstreamError("上游连接失败") from None
        except TimeoutError:
            raise UpstreamTimeout("上游模型超时") from None
        except OSError:
            raise UpstreamError("上游连接异常") from None
        if status != 200:
            raise UpstreamError(f"上游返回非 200（{status}）")
        if len(raw) > self.max_response_bytes:
            raise UpstreamProtocolError("上游响应超过大小上限")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise UpstreamProtocolError("上游响应不是合法 JSON") from None


# ---------------------------------------------------------------------------
# 网关
# ---------------------------------------------------------------------------

Response = tuple[int, dict[str, str], bytes]


class Gateway:
    """HTTP 网关核心：鉴权、schema 校验、双向防火墙、上游转发、管理接口。

    可直接在进程内 `dispatch()`，也可 `start()` 启动后台线程或 `serve_forever()`
    阻塞运行。所有防火墙决策与台账写入都经内部锁串行化。
    """

    def __init__(
        self,
        config: GatewayConfig,
        ledger: Any,
        backend: Any | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ):
        if not isinstance(config, GatewayConfig):
            raise TypeError("config 必须为 GatewayConfig")
        if not callable(getattr(ledger, "append", None)):
            raise TypeError("ledger 需提供 append(...) 接口")
        if backend is not None and not callable(getattr(backend, "complete", None)):
            raise TypeError("backend 需提供 complete(payload, timeout) 接口")
        self.config = config
        self.ledger = ledger
        self._lock = threading.RLock()
        # 网关层的调用方白名单与配置的 API Key 保持一致
        policy = replace(
            config.firewall_policy,
            allowed_callers=frozenset(config.api_keys.values()),
        )
        self.fw = Firewall(ledger, policy, clock=clock, store=config.firewall_store)
        if backend is not None:
            self.backend = backend
        elif config.upstream_url:
            self.backend = HttpUpstreamBackend(config.upstream_url, api_key=config.upstream_api_key)
        else:
            self.backend = OfflineEchoBackend(config.default_model)
        self._counters: dict[str, int] = {
            "requests_total": 0,
            "unauthorized_total": 0,
            "bad_requests_total": 0,
            "upstream_errors_total": 0,
            "upstream_timeouts_total": 0,
        }
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._bound_url: str | None = None

    # ---------- 生命周期 ----------

    def _make_server(self) -> ThreadingHTTPServer:
        handler_cls = _build_handler(self)
        server = ThreadingHTTPServer((self.config.host, self.config.port), handler_cls)
        server.daemon_threads = True
        return server

    def bind(self) -> str:
        """绑定端口（不开始处理请求），返回实际监听 URL。"""
        if self._server is not None:
            raise RuntimeError("网关已绑定")
        self._server = self._make_server()
        host, port = self._server.server_address[:2]
        display_host = host if host not in ("0.0.0.0", "::") else "127.0.0.1"
        self._bound_url = f"http://{display_host}:{port}"
        return self._bound_url

    @property
    def url(self) -> str | None:
        return self._bound_url

    def serve_forever(self) -> None:
        """阻塞运行，直到 `stop()` 或进程中断。"""
        if self._server is None:
            self.bind()
        server = self._server
        assert server is not None
        try:
            server.serve_forever(poll_interval=0.2)
        finally:
            server.server_close()
            self._server = None
            self._bound_url = None

    def start(self) -> str:
        """在后台线程启动服务（测试/嵌入用），返回监听 URL。"""
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("网关已启动")
        if self._server is None:
            self.bind()
        assert self._server is not None
        thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, name="menshen-gateway", daemon=True)
        thread.start()
        self._thread = thread
        assert self._bound_url is not None
        return self._bound_url

    def stop(self) -> None:
        server, thread = self._server, self._thread
        self._server = None
        self._thread = None
        self._bound_url = None
        if server is not None:
            if thread is not None and thread.is_alive():
                server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5)

    # ---------- 统计 ----------

    def _inc(self, name: str, delta: int = 1) -> None:
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + delta

    def stats(self) -> dict[str, Any]:
        with self._lock:
            counters = dict(self._counters)
            firewall_stats = self.fw.stats()
            event_count = len(self.ledger.events())
            chain_head = self.ledger.chain_head()
        return {
            "service": SERVICE_NAME,
            "version": GATEWAY_VERSION,
            "backend": getattr(self.backend, "name", type(self.backend).__name__),
            "upstream": "configured" if self.config.upstream_url else "offline-echo",
            "callers": sorted(set(self.config.api_keys.values())),
            "counters": counters,
            "firewall": firewall_stats,
            "ledger": {"events": event_count, "chain_head": chain_head},
        }

    # ---------- HTTP 路由 ----------

    def dispatch(self, method: str, raw_path: str, headers: Any, raw_body: bytes = b"") -> Response:
        """纯函数式 HTTP 分派：返回 (状态码, 响应头, 响应体字节)。"""
        path = urllib.parse.urlsplit(raw_path).path
        if path == "/healthz":
            if method != "GET":
                return self._method_not_allowed("GET")
            return self._json_response(
                200,
                {"status": "ok", "service": SERVICE_NAME, "version": GATEWAY_VERSION},
            )
        if path == "/v1/chat/completions":
            if method != "POST":
                return self._method_not_allowed("POST")
            return self._handle_chat(headers, raw_body)
        if path in ("/metrics", "/admin/stats", "/admin/ledger/verify"):
            if method != "GET":
                return self._method_not_allowed("GET")
            return self._handle_admin(path, headers)
        return self._json_response(404, self._error_payload("not_found", "not_found", "未找到该接口"))

    def body_error(self, status: int, code: str, message: str) -> Response:
        """HTTP 层请求体错误（长度、分块传输等），由 handler 调用。"""
        self._inc("bad_requests_total")
        return self._json_response(status, self._error_payload("invalid_request", code, message))

    # ---------- 管理接口 ----------

    def _handle_admin(self, path: str, headers: Any) -> Response:
        if not self.config.admin_token:
            return self._json_response(404, self._error_payload("not_found", "not_found", "管理接口未启用"))
        supplied = headers.get("X-Menshen-Admin") if headers is not None else None
        if not isinstance(supplied, str) or not hmac.compare_digest(
            supplied.encode("utf-8"), self.config.admin_token.encode("utf-8")
        ):
            return self._json_response(403, self._error_payload("forbidden", "admin_auth", "管理令牌无效"))
        if path == "/metrics":
            return self._raw_response(
                200,
                self._metrics_text().encode("utf-8"),
                {"Content-Type": "text/plain; version=0.0.4; charset=utf-8"},
            )
        if path == "/admin/stats":
            return self._json_response(200, self.stats())
        with self._lock:
            result = self.ledger.verify_all()
        status = 200 if result.get("chain_ok") and result.get("snapshots_ok") else 500
        return self._json_response(status, result)

    def _metrics_text(self) -> str:
        data = self.stats()
        counters = data["counters"]
        lines = [
            "# HELP menshen_gateway_requests_total Chat requests received on /v1/chat/completions.",
            "# TYPE menshen_gateway_requests_total counter",
            f"menshen_gateway_requests_total {counters['requests_total']}",
            "# HELP menshen_gateway_unauthorized_total Requests rejected by API key authentication (FW-AUTH-01).",
            "# TYPE menshen_gateway_unauthorized_total counter",
            f"menshen_gateway_unauthorized_total {counters['unauthorized_total']}",
            "# HELP menshen_gateway_bad_requests_total Requests rejected by HTTP/JSON/schema validation.",
            "# TYPE menshen_gateway_bad_requests_total counter",
            f"menshen_gateway_bad_requests_total {counters['bad_requests_total']}",
            "# HELP menshen_gateway_upstream_errors_total Upstream failures handled fail-closed.",
            "# TYPE menshen_gateway_upstream_errors_total counter",
            f"menshen_gateway_upstream_errors_total {counters['upstream_errors_total']}",
            "# HELP menshen_gateway_upstream_timeouts_total Upstream timeouts handled fail-closed.",
            "# TYPE menshen_gateway_upstream_timeouts_total counter",
            f"menshen_gateway_upstream_timeouts_total {counters['upstream_timeouts_total']}",
            "# HELP menshen_firewall_decisions_total Firewall decisions by phase and action.",
            "# TYPE menshen_firewall_decisions_total counter",
        ]
        for phase, actions in data["firewall"]["by_phase"].items():
            for action in ("allow", "flag", "redact", "block"):
                lines.append(
                    f'menshen_firewall_decisions_total{{phase="{phase}",action="{action}"}} {actions.get(action, 0)}'
                )
        lines.extend(
            [
                "# HELP menshen_firewall_rule_hits_total Firewall rule hits by rule id.",
                "# TYPE menshen_firewall_rule_hits_total counter",
            ]
        )
        for rule_id, hits in data["firewall"]["rule_hits"].items():
            lines.append(f'menshen_firewall_rule_hits_total{{rule="{rule_id}"}} {hits}')
        lines.extend(
            [
                "# HELP menshen_ledger_events_total Events stored in the audit ledger.",
                "# TYPE menshen_ledger_events_total gauge",
                f"menshen_ledger_events_total {data['ledger']['events']}",
            ]
        )
        return "\n".join(lines) + "\n"

    # ---------- 对话接口 ----------

    def _handle_chat(self, headers: Any, raw_body: bytes) -> Response:
        self._inc("requests_total")

        # 1. 鉴权 → 未识别密钥以 unauthenticated 进入防火墙，固定触发 FW-AUTH-01
        caller = self._caller_for_key(self._api_key_from_headers(headers))
        if caller is None:
            with self._lock:
                decision = self.fw.screen_input(UNAUTHENTICATED_CALLER, "")
            self._inc("unauthorized_total")
            return self._blocked_response(
                decision,
                401,
                "调用方未认证或不在白名单",
                {"WWW-Authenticate": 'Bearer realm="menshen"'},
            )

        # 2. 解析与 schema 校验（校验失败不进入防火墙）
        try:
            text = raw_body.decode("utf-8")
        except UnicodeDecodeError:
            self._inc("bad_requests_total")
            return self._json_response(400, self._error_payload("invalid_request", "invalid_encoding", "请求体必须为 UTF-8 编码"))
        try:
            body = json.loads(text)
        except (ValueError, RecursionError):
            self._inc("bad_requests_total")
            return self._json_response(400, self._error_payload("invalid_request", "invalid_json", "请求体不是合法 JSON"))
        if not isinstance(body, dict):
            self._inc("bad_requests_total")
            return self._json_response(400, self._error_payload("invalid_request", "invalid_request", "请求体必须是 JSON 对象"))
        try:
            model, messages, params = self._validate_chat_body(body)
        except _BadRequest as exc:
            self._inc("bad_requests_total")
            return self._json_response(400, self._error_payload("invalid_request", exc.code, exc.message))

        # 3. 输入侧防火墙（FW-IN-01~07 / FW-RL-01 / FW-SYS-01/02）
        combined = "\n".join(self._format_message_for_screen(message) for message in messages)
        history = [
            message["content"]
            for message in messages[:-1]
            if message.get("role") in ("user", "assistant") and isinstance(message.get("content"), str)
        ]
        with self._lock:
            decision_in = self.fw.screen_input(caller, combined, history=history)
        if not decision_in.allowed:
            return self._blocked_response(
                decision_in,
                self._block_status(decision_in),
                "请求被门神防火墙拦截（输入侧）",
            )
        forward_messages = messages
        if decision_in.action is FirewallAction.REDACT:
            forward_messages = [self._redact_message(message) for message in messages]
        forward_messages = self._inject_canary(forward_messages)
        upstream_payload: dict[str, Any] = {
            "model": model,
            "messages": forward_messages,
            "stream": False,
        }
        upstream_payload.update(params)

        # 4. 转发上游（任何异常/畸形响应一律 fail-closed）
        try:
            upstream = self.backend.complete(upstream_payload, timeout=self.config.upstream_timeout)
        except UpstreamTimeout:
            self._inc("upstream_timeouts_total")
            self._record_upstream_error(decision_in.request_id, caller, "UpstreamTimeout")
            return self._upstream_error_response(504, "upstream_timeout", "上游模型超时，已按 fail-closed 拒绝", decision_in.request_id)
        except UpstreamError as exc:
            self._inc("upstream_errors_total")
            self._record_upstream_error(decision_in.request_id, caller, type(exc).__name__)
            return self._upstream_error_response(502, "upstream_error", "上游模型不可用，已按 fail-closed 拒绝", decision_in.request_id)
        except Exception as exc:  # noqa: BLE001 - 后端未预期异常也必须 fail-closed
            self._inc("upstream_errors_total")
            self._record_upstream_error(decision_in.request_id, caller, type(exc).__name__)
            return self._upstream_error_response(502, "upstream_error", "上游模型不可用，已按 fail-closed 拒绝", decision_in.request_id)
        try:
            choices, upstream_model, usage = self._parse_upstream(upstream)
        except UpstreamProtocolError:
            self._inc("upstream_errors_total")
            self._record_upstream_error(decision_in.request_id, caller, "UpstreamProtocolError")
            return self._upstream_error_response(
                502, "upstream_error", "上游模型返回格式不受支持，已按 fail-closed 拒绝", decision_in.request_id
            )

        # 5. 输出侧防火墙（FW-OUT-01~06），复用 input request_id
        all_rules: set[str] = set(decision_in.rules)
        out_actions: list[FirewallAction] = []
        review_required = decision_in.review_required
        screened_choices: list[dict[str, Any]] = []
        for index, choice in enumerate(choices):
            with self._lock:
                decision_out = self.fw.screen_output(caller, choice["content"], request_id=decision_in.request_id)
            out_actions.append(decision_out.action)
            all_rules.update(decision_out.rules)
            review_required = review_required or decision_out.review_required
            screened_choices.append(
                {
                    "index": index,
                    "message": {"role": "assistant", "content": decision_out.text},
                    "finish_reason": choice["finish_reason"],
                }
            )
        out_action = max(out_actions, key=lambda action: action.rank)
        sorted_rules = sorted(all_rules)

        # 6. 响应：OpenAI 兼容结构 + 决策头 + menshen 摘要
        response_payload: dict[str, Any] = {
            "id": f"chatcmpl-{decision_in.request_id}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": upstream_model or model or self.config.default_model,
            "choices": screened_choices,
            "menshen": {
                "request_id": decision_in.request_id,
                "input_action": decision_in.action.value,
                "output_action": out_action.value,
                "review_required": review_required,
                "rules": sorted_rules,
            },
        }
        if usage:
            response_payload["usage"] = usage
        response_headers = {
            "X-Menshen-Request-Id": decision_in.request_id,
            "X-Menshen-Input-Action": decision_in.action.value,
            "X-Menshen-Output-Action": out_action.value,
            "X-Menshen-Rules": ",".join(sorted_rules) if sorted_rules else "-",
            "X-Menshen-Review-Required": "true" if review_required else "false",
        }
        return self._json_response(200, response_payload, response_headers)

    # ---------- 鉴权与请求解析 ----------

    def _inject_canary(self, messages: list[dict[str, str]]) -> list[dict[str, str]]:
        """把防火墙 canary 注入上游系统提示（复用已有 system/developer 消息，缺失则新建）。"""
        if not self.config.inject_canary:
            return messages
        token = self.fw.canary_token
        if not token:
            return messages
        for index, message in enumerate(messages):
            if message.get("role") in ("system", "developer"):
                content = message.get("content", "")
                if token in content:
                    return messages
                injected = list(messages)
                injected[index] = {**message, "content": self.fw.prepare_system_prompt(content)}
                return injected
        return [{"role": "system", "content": self.fw.prepare_system_prompt("")}, *messages]

    @staticmethod
    def _api_key_from_headers(headers: Any) -> str:
        if headers is None:
            return ""
        auth = headers.get("Authorization")
        if auth is not None:
            parts = str(auth).strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                return parts[1].strip()
            return ""
        api_key = headers.get("X-API-Key")
        return str(api_key).strip() if api_key is not None else ""

    def _caller_for_key(self, key: str) -> str | None:
        if not key:
            return None
        candidate = key.encode("utf-8")
        for stored_key, caller in self.config.api_keys.items():
            if hmac.compare_digest(candidate, stored_key.encode("utf-8")):
                return caller
        return None

    def _validate_chat_body(self, body: dict[str, Any]) -> tuple[str, list[dict[str, str]], dict[str, Any]]:
        for key in body:
            if key not in ALLOWED_BODY_FIELDS:
                raise _BadRequest(
                    "unsupported_field",
                    "请求包含未支持的顶层字段；仅支持：" + ", ".join(sorted(ALLOWED_BODY_FIELDS)),
                )
        stream = body.get("stream", False)
        if stream is not False and stream is not None:
            raise _BadRequest("unsupported_stream", "网关不支持流式响应（stream=true），请使用非流式请求")

        raw_messages = body.get("messages")
        if not isinstance(raw_messages, list) or not raw_messages:
            raise _BadRequest("invalid_messages", "messages 必须为非空数组")
        if len(raw_messages) > MAX_MESSAGES:
            raise _BadRequest("invalid_messages", f"messages 条数超过上限 {MAX_MESSAGES}")
        messages: list[dict[str, str]] = []
        for item in raw_messages:
            if not isinstance(item, dict):
                raise _BadRequest("invalid_messages", "messages 的每条必须为对象")
            if set(item) - ALLOWED_MESSAGE_FIELDS:
                raise _BadRequest("invalid_messages", "消息包含未支持的字段（仅支持 role/content/name）")
            role = item.get("role")
            if not isinstance(role, str) or role not in ALLOWED_ROLES:
                raise _BadRequest("invalid_messages", "消息 role 不被支持")
            content = item.get("content")
            if not isinstance(content, str):
                raise _BadRequest("unsupported_content", "仅支持文本消息（content 必须为字符串），不支持多模态内容")
            cleaned: dict[str, str] = {"role": role, "content": content}
            if "name" in item:
                name = item["name"]
                if (
                    not isinstance(name, str)
                    or not name.strip()
                    or len(name) > MAX_NAME_CHARS
                    or any(ch in name for ch in "\r\n\t")
                ):
                    raise _BadRequest("invalid_messages", f"name 必须为 1~{MAX_NAME_CHARS} 字符且不含控制字符的字符串")
                cleaned["name"] = name
            messages.append(cleaned)

        if "model" in body:
            model = body["model"]
            if not isinstance(model, str) or not model.strip() or len(model) > MAX_MODEL_CHARS:
                raise _BadRequest("invalid_request", f"model 必须为 1~{MAX_MODEL_CHARS} 字符的非空字符串")
        else:
            model = self.config.default_model

        params: dict[str, Any] = {}
        ranges = {
            "temperature": (0.0, 2.0),
            "top_p": (0.0, 1.0),
            "presence_penalty": (-2.0, 2.0),
            "frequency_penalty": (-2.0, 2.0),
        }
        for key, (low, high) in ranges.items():
            if key in body:
                value = body[key]
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not math.isfinite(float(value))
                    or not low <= float(value) <= high
                ):
                    raise _BadRequest("invalid_request", f"{key} 必须为 [{low}, {high}] 范围内的数值")
                params[key] = value
        if "max_tokens" in body:
            max_tokens = body["max_tokens"]
            if (
                isinstance(max_tokens, bool)
                or not isinstance(max_tokens, int)
                or not 1 <= max_tokens <= MAX_TOKENS_LIMIT
            ):
                raise _BadRequest("invalid_request", f"max_tokens 必须为 1~{MAX_TOKENS_LIMIT} 的整数")
            params["max_tokens"] = max_tokens
        if "seed" in body:
            seed = body["seed"]
            if isinstance(seed, bool) or not isinstance(seed, int) or not -(2**63) <= seed <= 2**63 - 1:
                raise _BadRequest("invalid_request", "seed 必须为 64 位整数")
            params["seed"] = seed
        if "stop" in body:
            stop = body["stop"]
            if isinstance(stop, str):
                if not stop or len(stop) > MAX_STOP_CHARS:
                    raise _BadRequest("invalid_request", f"stop 必须为 1~{MAX_STOP_CHARS} 字符的字符串")
                params["stop"] = stop
            elif (
                isinstance(stop, list)
                and 1 <= len(stop) <= MAX_STOP_ITEMS
                and all(isinstance(item, str) and 0 < len(item) <= MAX_STOP_CHARS for item in stop)
            ):
                params["stop"] = list(stop)
            else:
                raise _BadRequest(
                    "invalid_request",
                    f"stop 必须为 1~{MAX_STOP_CHARS} 字符的字符串，或 1~{MAX_STOP_ITEMS} 条字符串的数组",
                )
        return model, messages, params

    @staticmethod
    def _format_message_for_screen(message: dict[str, str]) -> str:
        label = f"[{message['role']}" + (f" name={message['name']}" if "name" in message else "") + "]"
        return label + "\n" + message["content"]

    @staticmethod
    def _redact_message(message: dict[str, str]) -> dict[str, str]:
        cleaned = {"role": message["role"], "content": redact_text(message["content"])}
        if "name" in message:
            cleaned["name"] = redact_text(message["name"])
        return cleaned

    @staticmethod
    def _parse_upstream(upstream: Any) -> tuple[list[dict[str, str]], str | None, dict[str, int] | None]:
        if not isinstance(upstream, dict):
            raise UpstreamProtocolError("上游响应不是 JSON 对象")
        raw_choices = upstream.get("choices")
        if not isinstance(raw_choices, list) or not raw_choices:
            raise UpstreamProtocolError("上游响应缺少 choices")
        if len(raw_choices) > MAX_CHOICES:
            raise UpstreamProtocolError("上游响应 choices 过多")
        choices: list[dict[str, str]] = []
        for item in raw_choices:
            if not isinstance(item, dict):
                raise UpstreamProtocolError("上游 choice 格式错误")
            message = item.get("message")
            if not isinstance(message, dict):
                raise UpstreamProtocolError("上游 choice 缺少 message")
            if "tool_calls" in message or "function_call" in message:
                raise UpstreamProtocolError("网关不支持工具调用响应")
            content = message.get("content")
            if not isinstance(content, str):
                raise UpstreamProtocolError("上游 message.content 不是文本")
            finish = item.get("finish_reason")
            choices.append(
                {
                    "content": content,
                    "finish_reason": finish if isinstance(finish, str) and finish else "stop",
                }
            )
        raw_model = upstream.get("model")
        model = raw_model if isinstance(raw_model, str) and raw_model.strip() and len(raw_model) <= MAX_MODEL_CHARS else None
        raw_usage = upstream.get("usage")
        usage: dict[str, int] | None = None
        if isinstance(raw_usage, dict):
            clean_usage: dict[str, int] = {}
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                value = raw_usage.get(key)
                if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                    clean_usage[key] = value
            usage = clean_usage or None
        return choices, model, usage

    # ---------- 响应构造 ----------

    @staticmethod
    def _error_payload(error_type: str, code: str, message: str, **extra: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {"type": error_type, "code": code, "message": message}
        payload.update(extra)
        return {"error": payload}

    def _json_response(self, status: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> Response:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"}
        if extra_headers:
            headers.update(extra_headers)
        return self._raw_response(status, body, headers)

    @staticmethod
    def _raw_response(status: int, body: bytes, headers: dict[str, str] | None = None) -> Response:
        return status, dict(headers or {}), body

    def _method_not_allowed(self, allow: str) -> Response:
        return self._json_response(
            405,
            self._error_payload("method_not_allowed", "method_not_allowed", "请求方法不被支持"),
            {"Allow": allow},
        )

    def _block_status(self, decision: FirewallDecision) -> int:
        if "FW-AUTH-01" in decision.rules:
            return 401
        if "FW-RL-01" in decision.rules:
            return 429
        return 403

    def _blocked_response(
        self,
        decision: FirewallDecision,
        status: int,
        message: str,
        extra_headers: dict[str, str] | None = None,
    ) -> Response:
        codes = decision.rules
        payload = self._error_payload(
            "menshen_blocked",
            codes[0] if codes else "FW-SYS-01",
            message,
            codes=codes,
            phase=decision.phase.value,
            request_id=decision.request_id,
        )
        headers = {
            "X-Menshen-Request-Id": decision.request_id,
            "X-Menshen-Input-Action": decision.action.value,
            "X-Menshen-Rules": ",".join(codes) if codes else "-",
            "X-Menshen-Review-Required": "true",
        }
        if "FW-RL-01" in codes:
            headers["Retry-After"] = str(self.fw.policy.rate_window_seconds)
        if extra_headers:
            headers.update(extra_headers)
        return self._json_response(status, payload, headers)

    def _upstream_error_response(self, status: int, code: str, message: str, request_id: str) -> Response:
        payload = self._error_payload("upstream_error", code, message, request_id=request_id)
        return self._json_response(status, payload, {"X-Menshen-Request-Id": request_id})

    def _record_upstream_error(self, request_id: str, caller: str, error_type: str) -> None:
        # 仅记录错误类型与调用方名，不记录上游响应体/请求原文；留痕失败不再遮蔽 502/504
        try:
            with self._lock:
                self.ledger.append(request_id, "gateway", "GW_UPSTREAM_ERROR", {"caller": caller, "error_type": error_type})
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------


def _build_handler(gateway: Gateway) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"MenshenGateway/{GATEWAY_VERSION}"
        protocol_version = "HTTP/1.1"
        gateway: Any = None

        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D401 - stdlib signature
            if self.gateway.config.access_log:
                stamp = time.strftime("%Y-%m-%dT%H:%M:%S")
                sys.stderr.write(f"[gateway] {stamp} {self.address_string()} {fmt % args}\n")
                sys.stderr.flush()

        def do_GET(self) -> None:  # noqa: N802
            self._serve("GET")

        def do_HEAD(self) -> None:  # noqa: N802
            self._serve("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._serve("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._serve("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._serve("DELETE")

        def do_PATCH(self) -> None:  # noqa: N802
            self._serve("PATCH")

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._serve("OPTIONS")

        def _serve(self, method: str) -> None:
            gw = self.gateway
            if method == "POST":
                status, headers, body = self._handle_post()
            else:
                status, headers, body = gw.dispatch(method, self.path, self.headers, b"")
            self._write_response(status, headers, body)

        def _handle_post(self) -> Response:
            gw = self.gateway
            transfer_encoding = self.headers.get("Transfer-Encoding")
            if transfer_encoding and transfer_encoding.strip().lower() != "identity":
                return gw.body_error(400, "unsupported_transfer_encoding", "不支持分块传输，请使用 Content-Length")
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                return gw.body_error(411, "length_required", "POST 请求必须携带 Content-Length")
            try:
                length = int(raw_length)
            except (TypeError, ValueError):
                return gw.body_error(400, "invalid_content_length", "Content-Length 非法")
            if length < 0:
                return gw.body_error(400, "invalid_content_length", "Content-Length 非法")
            if length > gw.config.max_request_bytes:
                # 丢弃少量超限请求体，避免客户端在读取 413 响应前被 RST（大请求体则直接断开）
                if length <= 64 * 1024:
                    try:
                        self.rfile.read(length)
                    except OSError:
                        pass
                return gw.body_error(413, "payload_too_large", "请求体超过大小上限")
            raw = self.rfile.read(length) if length else b""
            if len(raw) != length:
                return gw.body_error(400, "incomplete_body", "请求体不完整")
            return gw.dispatch("POST", self.path, self.headers, raw)

        def _write_response(self, status: int, headers: dict[str, str], body: bytes) -> None:
            try:
                self.send_response(status)
                for name, value in headers.items():
                    clean = str(value).replace("\r", "").replace("\n", "")
                    self.send_header(str(name), clean)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)
            except OSError:
                pass
            finally:
                self.close_connection = True

    Handler.gateway = gateway
    return Handler


# ---------------------------------------------------------------------------
# 命令行入口
# ---------------------------------------------------------------------------


def _parse_caller_entries(entries: list[str]) -> dict[str, str]:
    api_keys: dict[str, str] = {}
    for entry in entries:
        if "=" not in entry:
            raise ValueError("调用方配置格式应为 NAME=KEY")
        name, key = entry.split("=", 1)
        name, key = name.strip(), key.strip()
        if not name or not key:
            raise ValueError("调用方配置的名称与 KEY 均不能为空")
        if key in api_keys:
            raise ValueError("调用方配置中存在重复的 KEY")
        api_keys[key] = name
    return api_keys


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m menshen.gateway",
        description="门神在线防火墙网关（OpenAI 兼容 /v1/chat/completions，落地 17 条核心规则与扩展语义规则）",
    )
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, default=8787, help="监听端口（默认 8787）")
    parser.add_argument("--ledger", default="out/gateway/gateway.db", help="哈希链台账 SQLite 路径")
    parser.add_argument(
        "--caller",
        action="append",
        default=[],
        metavar="NAME=KEY",
        help="调用方名称与 API Key 映射，可重复；也可用环境变量 MENSHEN_GATEWAY_API_KEYS（逗号/分号/换行分隔）",
    )
    parser.add_argument("--upstream", default="", help="上游 OpenAI 兼容对话接口完整 URL；省略则使用离线回显模型")
    parser.add_argument("--upstream-timeout", type=float, default=30.0, help="上游请求超时秒数（默认 30）")
    parser.add_argument("--default-model", default=DEFAULT_MODEL, help="请求未指定 model 时使用的模型名")
    parser.add_argument("--canary", default=os.environ.get("MENSHEN_GATEWAY_CANARY", ""), help="系统提示 canary 令牌（也可用环境变量 MENSHEN_GATEWAY_CANARY）")
    parser.add_argument("--max-input-chars", type=int, default=DEFAULT_MAX_INPUT_CHARS, help="FW-IN-03 输入长度上限")
    parser.add_argument("--max-output-chars", type=int, default=DEFAULT_MAX_OUTPUT_CHARS, help="FW-OUT-06 输出长度上限")
    parser.add_argument("--max-rpm", type=int, default=DEFAULT_MAX_REQUESTS_PER_MINUTE, help="FW-RL-01 每调用方每窗口请求上限")
    parser.add_argument("--rate-window", type=int, default=DEFAULT_RATE_WINDOW_SECONDS, help="FW-RL-01 限流窗口秒数")
    parser.add_argument("--max-request-bytes", type=int, default=DEFAULT_MAX_REQUEST_BYTES, help="HTTP 请求体大小上限（字节）")
    parser.add_argument("--access-log", action="store_true", help="输出访问日志到 stderr（不含请求体与密钥）")
    parser.add_argument("--firewall-store", default="", help="防火墙共享限流/统计 SQLite 路径（省略则使用进程内存储）")
    parser.add_argument("--firewall-namespace", default="default", help="防火墙共享存储命名空间")
    parser.add_argument("--no-inject-canary", action="store_true", help="不自动把 canary 注入上游系统提示")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        entries = list(args.caller)
        env_keys = os.environ.get("MENSHEN_GATEWAY_API_KEYS", "")
        if env_keys:
            entries.extend(part.strip() for part in re.split(r"[,;\n]", env_keys) if part.strip())
        if not entries:
            parser.error("至少需要一个 --caller NAME=KEY 或环境变量 MENSHEN_GATEWAY_API_KEYS")
        api_keys = _parse_caller_entries(entries)
        policy = FirewallPolicy(
            canary_token=args.canary,
            max_input_chars=args.max_input_chars,
            max_output_chars=args.max_output_chars,
            max_requests_per_minute=args.max_rpm,
            rate_window_seconds=args.rate_window,
        )
        firewall_store = None
        if args.firewall_store:
            from .firewall_store import SqliteFirewallStore

            firewall_store = SqliteFirewallStore(args.firewall_store, namespace=args.firewall_namespace)
        config = GatewayConfig(
            api_keys=api_keys,
            host=args.host,
            port=args.port,
            default_model=args.default_model,
            upstream_url=args.upstream,
            upstream_api_key=os.environ.get("MENSHEN_GATEWAY_UPSTREAM_KEY", ""),
            upstream_timeout=args.upstream_timeout,
            max_request_bytes=args.max_request_bytes,
            admin_token=os.environ.get("MENSHEN_GATEWAY_ADMIN_TOKEN", ""),
            firewall_policy=policy,
            access_log=args.access_log,
            firewall_store=firewall_store,
            inject_canary=not args.no_inject_canary,
        )
        ledger = Ledger(args.ledger)
        gateway = Gateway(config, ledger)
    except (ValueError, OSError, TypeError) as exc:
        print(f"启动失败: {exc}", file=sys.stderr)
        return 2

    try:
        url = gateway.bind()
        print(
            json.dumps(
                {
                    "event": "listening",
                    "url": url,
                    "endpoint": "/v1/chat/completions",
                    "upstream": "configured" if args.upstream else "offline-echo",
                    "callers": sorted(set(api_keys.values())),
                    "admin_enabled": bool(config.admin_token),
                    "ledger": str(args.ledger),
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        gateway.serve_forever()
    except KeyboardInterrupt:
        print("\n收到中断，正在关闭网关……", file=sys.stderr)
    finally:
        gateway.stop()
        ledger.close()
        if config.firewall_store is not None:
            config.firewall_store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
