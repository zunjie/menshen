"""工单系统对接：审批身份断言中的工单号必须能在真实工单系统核验绑定关系。

整改（遗留边界收敛）：原骨架只检查 ticket_id 非空，工单号与真实工单系统脱节。
- `TicketRecord`：工单最小事实（工单号、绑定案件、绑定审批主体、绑定角色、状态）；
- `LocalTicketRegistry`：本地登记簿（演示/离线/测试用），可关闭自动登记以强制预开单；
- `HttpTicketClient`：对接真实工单系统 HTTP JSON API（`GET {base_url}/tickets/{id}`，
  `Authorization: Bearer <token>`），仅允许 HTTPS（除非显式 allow_http 用于内网）、
  主机必须在白名单、禁止重定向、限制响应体积与超时；任何异常、超时、非 200、
  字段缺失或工单号不一致一律 fail closed 抛出 TicketError，绝不降级放行。

`ApprovalAuthority.issue()` 签发前调用 `check_binding()`；验签方也可配置同一
工单系统在投票时复检（默认开启复检），确保工单未被关闭/改绑。
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

TICKET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
ACTIVE_STATUSES = frozenset({"open", "approved"})
KNOWN_STATUSES = frozenset({"open", "approved", "closed", "revoked"})
MAX_RESPONSE_BYTES = 64 * 1024
MAX_TIMEOUT_SECONDS = 30.0


class TicketError(RuntimeError):
    """工单不存在、状态不可用、绑定不一致或工单系统不可达（fail closed）。"""


@dataclass(frozen=True)
class TicketRecord:
    ticket_id: str
    case_id: str
    approver_subject: str
    role: str
    status: str = "open"
    updated_at: str = ""
    source: str = "local"

    def to_dict(self) -> dict[str, str]:
        return {
            "ticket_id": self.ticket_id,
            "case_id": self.case_id,
            "approver_subject": self.approver_subject,
            "role": self.role,
            "status": self.status,
            "updated_at": self.updated_at,
            "source": self.source,
        }


def _validate_ticket_id(ticket_id: Any) -> str:
    if not isinstance(ticket_id, str) or not TICKET_ID_RE.match(ticket_id):
        raise TicketError("工单号格式非法（仅允许字母数字与 _ . : -，长度 1~64）")
    return ticket_id


class TicketSystem:
    """工单系统接口基类；子类实现 fetch()。"""

    source = "ticket-system"
    name = "ticket-system"

    def fetch(self, ticket_id: str) -> TicketRecord:  # pragma: no cover - 接口声明
        raise NotImplementedError

    def check_binding(self, ticket_id: str, case_id: str, subject: str, role: str) -> TicketRecord:
        """核验工单存在、状态允许审批、且与案件/主体/角色三方绑定一致。"""
        ticket_id = _validate_ticket_id(ticket_id)
        record = self.fetch(ticket_id)
        if not isinstance(record, TicketRecord):
            raise TicketError("工单系统返回格式非法")
        if record.ticket_id != ticket_id:
            raise TicketError("工单系统返回的工单号与请求不一致")
        if record.status not in KNOWN_STATUSES:
            raise TicketError(f"工单状态不可识别: {record.status}")
        if record.status not in ACTIVE_STATUSES:
            raise TicketError(f"工单 {ticket_id} 当前状态 {record.status}，不允许审批")
        if record.case_id != case_id:
            raise TicketError(f"工单 {ticket_id} 未绑定本案（case_id 不一致）")
        if record.approver_subject != subject:
            raise TicketError(f"工单 {ticket_id} 未指派给该审批人（approver_subject 不一致）")
        if record.role != role:
            raise TicketError(f"工单 {ticket_id} 的角色({record.role})与断言角色({role})不一致")
        return record


class LocalTicketRegistry(TicketSystem):
    """本地工单登记簿（演示 / 离线 / 测试）。

    auto_register=True（默认，仅用于演示与测试）会在签发时自动登记一张绑定工单；
    生产或严格离线部署应使用 auto_register=False 先开单再签发，或改用 HttpTicketClient。
    """

    def __init__(self, auto_register: bool = True):
        self.auto_register = auto_register
        self.source = "local-registry" + (":auto-register" if auto_register else "")
        self.name = self.source
        self._tickets: dict[str, TicketRecord] = {}

    def __len__(self) -> int:
        return len(self._tickets)

    def open_ticket(
        self,
        ticket_id: str,
        case_id: str,
        subject: str,
        role: str,
        status: str = "open",
        updated_at: str = "",
    ) -> TicketRecord:
        ticket_id = _validate_ticket_id(ticket_id)
        if status not in KNOWN_STATUSES:
            raise TicketError(f"工单状态不可识别: {status}")
        record = TicketRecord(
            ticket_id=ticket_id,
            case_id=str(case_id),
            approver_subject=str(subject),
            role=str(role),
            status=status,
            updated_at=str(updated_at),
            source="local-registry",
        )
        existing = self._tickets.get(ticket_id)
        if existing is not None and (
            existing.case_id != record.case_id
            or existing.approver_subject != record.approver_subject
            or existing.role != record.role
        ):
            raise TicketError(f"工单 {ticket_id} 已绑定其他案件/主体/角色，禁止改绑")
        self._tickets[ticket_id] = record
        return record

    def set_status(self, ticket_id: str, status: str) -> TicketRecord:
        ticket_id = _validate_ticket_id(ticket_id)
        if status not in KNOWN_STATUSES:
            raise TicketError(f"工单状态不可识别: {status}")
        existing = self._tickets.get(ticket_id)
        if existing is None:
            raise TicketError(f"工单不存在: {ticket_id}")
        updated = TicketRecord(
            ticket_id=existing.ticket_id,
            case_id=existing.case_id,
            approver_subject=existing.approver_subject,
            role=existing.role,
            status=status,
            updated_at=existing.updated_at,
            source="local-registry",
        )
        self._tickets[ticket_id] = updated
        return updated

    def fetch(self, ticket_id: str) -> TicketRecord:
        ticket_id = _validate_ticket_id(ticket_id)
        record = self._tickets.get(ticket_id)
        if record is None:
            raise TicketError(f"工单不存在: {ticket_id}")
        return record

    def check_binding(self, ticket_id: str, case_id: str, subject: str, role: str) -> TicketRecord:
        ticket_id = _validate_ticket_id(ticket_id)
        if ticket_id not in self._tickets:
            if not self.auto_register:
                raise TicketError(f"工单不存在或未登记: {ticket_id}")
            self.open_ticket(ticket_id, case_id, subject, role)
        return super().check_binding(ticket_id, case_id, subject, role)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """拒绝任何重定向，避免 Bearer 令牌被带到非白名单主机。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - stdlib signature
        raise TicketError(f"工单系统返回重定向（{code}），已拒绝跟随")


class HttpTicketClient(TicketSystem):
    """真实工单系统 HTTP 客户端（获取即核验，失败一律 fail closed）。"""

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        allowed_hosts: set[str] | frozenset[str] | None = None,
        timeout: float = 5.0,
        allow_http: bool = False,
    ):
        parsed = urllib.parse.urlsplit(str(base_url or ""))
        if parsed.username or parsed.password:
            raise TicketError("工单系统 base_url 不得包含内嵌凭据")
        if parsed.scheme not in ("https", "http"):
            raise TicketError("工单系统 base_url 必须以 https 开头")
        if parsed.scheme == "http" and not allow_http:
            raise TicketError("工单系统必须使用 HTTPS（内网明文需显式 allow_http=True）")
        if not parsed.hostname:
            raise TicketError("工单系统 base_url 缺少主机名")
        if not isinstance(token, str) or not token.strip():
            raise TicketError("工单系统访问令牌不能为空")
        if not (0 < float(timeout) <= MAX_TIMEOUT_SECONDS):
            raise TicketError(f"工单系统超时须在 (0, {MAX_TIMEOUT_SECONDS}] 秒内")
        hosts = {h.lower() for h in (allowed_hosts or {parsed.hostname}) if h}
        if parsed.hostname.lower() not in hosts:
            raise TicketError("工单系统主机不在出口白名单内")
        self._base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
        self._host = parsed.hostname.lower()
        self._token = token
        self._allowed_hosts = frozenset(hosts)
        self._timeout = float(timeout)
        self.source = f"http-ticket:{self._host}"
        self.name = self.source
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def fetch(self, ticket_id: str) -> TicketRecord:
        ticket_id = _validate_ticket_id(ticket_id)
        url = f"{self._base}/tickets/{urllib.parse.quote(ticket_id, safe='')}"
        request = urllib.request.Request(
            url,
            headers={"Authorization": f"Bearer {self._token}", "Accept": "application/json"},
            method="GET",
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as resp:
                status = getattr(resp, "status", resp.getcode())
                if status != 200:
                    raise TicketError(f"工单系统返回 HTTP {status}")
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except TicketError:
            raise
        except urllib.error.HTTPError as exc:
            raise TicketError(f"工单系统返回 HTTP {exc.code}（工单不存在或无权限）") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise TicketError(f"工单系统不可达或超时（fail closed）: {type(exc).__name__}") from exc
        if len(raw) > MAX_RESPONSE_BYTES:
            raise TicketError("工单系统响应超过体积上限")
        try:
            data: Any = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TicketError("工单系统响应不是合法 JSON") from exc
        return self._parse(data, ticket_id)

    def _parse(self, data: Any, ticket_id: str) -> TicketRecord:
        if not isinstance(data, dict):
            raise TicketError("工单系统响应必须为 JSON 对象")
        fields = {}
        for key in ("ticket_id", "case_id", "approver_subject", "role", "status"):
            value = data.get(key)
            if not isinstance(value, str) or not value.strip():
                raise TicketError(f"工单系统响应缺少字段或类型非法: {key}")
            fields[key] = value.strip()
        if fields["ticket_id"] != ticket_id:
            raise TicketError("工单系统返回的工单号与请求不一致")
        if fields["status"] not in KNOWN_STATUSES:
            raise TicketError(f"工单状态不可识别: {fields['status']}")
        updated_at = data.get("updated_at")
        return TicketRecord(
            ticket_id=fields["ticket_id"],
            case_id=fields["case_id"],
            approver_subject=fields["approver_subject"],
            role=fields["role"],
            status=fields["status"],
            updated_at=updated_at if isinstance(updated_at, str) else "",
            source=self.source,
        )
