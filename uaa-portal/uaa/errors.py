"""统一错误模型。

对外只暴露「稳定错误码 + 泛化描述」，绝不回显：
- 账号是否存在（防用户枚举）
- 具体哪个因子失败（防定向爆破）
- 内部异常栈、SQL、密钥 kid 之外的内部标识
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ApiError(Exception):
    code: str
    message: str
    status: int = 400
    internal: str | None = None      # 仅进日志，绝不返回给客户端

    def __str__(self) -> str:        # pragma: no cover - 调试用
        return f"{self.code}: {self.message}"


class InvalidCredentials(ApiError):
    def __init__(self, internal: str | None = None):
        super().__init__(
            code="invalid_credentials",
            message="账号或凭据不正确",   # 与「用户不存在」完全一致
            status=401,
            internal=internal,
        )


class RateLimited(ApiError):
    def __init__(self, retry_after: int):
        super().__init__(
            code="rate_limited",
            message="尝试过于频繁，请稍后再试",
            status=429,
            internal=f"retry_after={retry_after}",
        )
        self.retry_after = retry_after


class StepUpRequired(ApiError):
    def __init__(self, required_aal: int, action: str):
        super().__init__(
            code="step_up_required",
            message="该操作需要重新验证身份",
            status=403,
            internal=f"action={action} required_aal={required_aal}",
        )


class CsrfError(ApiError):
    def __init__(self, reason: str = ""):
        super().__init__(code="csrf_failed", message="请求校验失败，请刷新页面重试",
                         status=403, internal=reason)


class InvalidClient(ApiError):
    def __init__(self, internal: str):
        super().__init__(code="invalid_client", message="接入方校验失败", status=401, internal=internal)


class InvalidRequest(ApiError):
    def __init__(self, internal: str):
        super().__init__(code="invalid_request", message="请求参数不合法", status=400, internal=internal)
