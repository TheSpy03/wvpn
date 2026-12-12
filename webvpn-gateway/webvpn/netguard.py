"""出口守卫：SSRF 防护的唯一实现点。

设计上有两个不能妥协的点，其余都是细节：

1. **校验与连接必须使用同一个 IP。**
   只做「解析 → 校验 → 把域名交给 HTTP 库去连」是不够的：HTTP 库会再解析一次，
   两步之间 DNS 可以变（DNS rebinding）。因此这里返回一个已校验的 IP，
   调用方拿这个字面 IP 去连，并把原域名放进 Host 头与 TLS 的 SNI。
   域名只用于「说明想连谁」，连接目标由校验结果决定。

2. **任何一个解析结果非法就整体拒绝。**
   攻击者可以用多 A 记录轮询：一次给合法 IP 让校验通过，下一次给 169.254.169.254。
   「取第一个合法的」就是把轮询变成抽奖，迟早中。
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket

from .config import Settings


class EgressDenied(Exception):
    """出口被拒。message 会进审计，但绝不回显给用户（避免变扫描器）。"""

    def __init__(self, reason: str, *, detail: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def _canonical(ip: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    """把 IPv4-mapped IPv6 还原成 IPv4。

    `::ffff:127.0.0.1` 在 Python 里是 IPv6 地址，用 IPv4 网段判断会漏网；
    而内核在 connect 时会把它当 IPv4 处理。两边语义必须对齐。
    """
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def check_ip(ip_str: str, s: Settings, *, self_ips: tuple[str, ...] = ()) -> None:
    """校验单个 IP 是否允许连接。不通过抛 EgressDenied。"""
    try:
        ip = _canonical(ipaddress.ip_address(ip_str))
    except ValueError as exc:
        raise EgressDenied("地址无法解析", detail=ip_str[:64]) from exc

    for net in s.forbidden_nets:
        if ip.version == net.version and ip in net:
            raise EgressDenied("目标地址属于禁止网段", detail=f"{ip} in {net}")

    if any(ip == _canonical(ipaddress.ip_address(x)) for x in self_ips if x):
        raise EgressDenied("目标指向网关或统一认证自身",
                           detail=f"self-reference {ip}")

    if not any(ip.version == net.version and ip in net for net in s.allow_cidrs):
        raise EgressDenied("目标地址不在允许代理的网段内", detail=str(ip))


# 解析器接缝：生产环境永远是 getaddrinfo，测试可以替换它来模拟内网域名。
# 注意替换的只是「域名 → 地址」这一步，之后所有地址仍然逐个过 check_ip，
# 所以这不是绕过校验，而是让校验在可控输入下被真正执行。
RESOLVER = None                      # async (host, port) -> list[str]


async def _default_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    out: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in out:
            out.append(addr)
    return out


async def resolve_checked(host: str, port: int, s: Settings,
                          *, self_ips: tuple[str, ...] = ()) -> tuple[str, int]:
    """解析并校验主机，返回 (ip, family)。

    所有解析结果都必须通过校验；任何一个不通过即整体拒绝。
    """
    if port not in s.allowed_ports:
        raise EgressDenied("端口不在允许列表", detail=str(port))

    # 已经是字面 IP 时不必解析，但同样要过校验
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        check_ip(str(ip), s, self_ips=self_ips)
        return str(ip), ip.version
    except ValueError:
        pass

    try:
        addrs = await (RESOLVER or _default_resolver)(host, port)
    except socket.gaierror as exc:
        raise EgressDenied("域名解析失败", detail=f"{host}: {exc}") from exc
    if not addrs:
        raise EgressDenied("域名无解析结果", detail=host)

    seen: list[str] = []
    for addr in addrs:
        if addr in seen:
            continue
        # 任何一个解析结果非法就整体拒绝：多 A 记录轮询会把「取第一个合法的」
        # 变成抽奖，只要有一次命中就能打到内网。
        check_ip(addr, s, self_ips=self_ips)
        seen.append(addr)
    if not seen:
        raise EgressDenied("域名无可用地址", detail=host)

    first = ipaddress.ip_address(seen[0])
    return str(_canonical(first)), first.version


def redact_ip(ip: str) -> str:
    """审计里只留网段，不留完整地址。

    完整内网地址进日志，等于把内网拓扑抄一份放在日志服务器上 —— 而日志服务器的
    访问控制通常比业务系统松得多。
    """
    try:
        addr = _canonical(ipaddress.ip_address(ip))
        prefix = 24 if addr.version == 4 else 48
        return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))
    except ValueError:
        return "?"
