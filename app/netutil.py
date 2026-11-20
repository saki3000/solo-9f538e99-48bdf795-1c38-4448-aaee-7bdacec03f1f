"""socket 工具：DF 位与 DSCP/TOS。

- ``set_dont_fragment``：设置 DF（Don't Fragment）位，禁止 IP 分片；
- ``set_receive_tos``：让接收 socket 随数据报返回 TOS 辅助消息（含 DSCP）；
- ``extract_dscp``：从 recvmsg 的辅助数据中提取实收 DSCP；
- ``set_packet_dscp``：为下一次发送设置 DSCP（写 IP_TOS）。
"""
from __future__ import annotations

import socket
from typing import Iterable, Optional, Tuple

# Linux 常量兜底（某些 Python 构建未导出）
IP_MTU_DISCOVER = getattr(socket, "IP_MTU_DISCOVER", 10)
IP_PMTUDISC_DO = getattr(socket, "IP_PMTUDISC_DO", 2)
# 内核 5.0+ 才提供 IP_RECVDSCP；老内核只有 IP_RECVTOS
IP_RECVDSCP = getattr(socket, "IP_RECVDSCP", None)
# 辅助消息缓冲区大小：TOS/DSCP 各 1 字节，按 CMSG 对齐预留
ANCILLARY_BUF_SIZE = 64


def set_dont_fragment(sock) -> bool:  # noqa: ANN001, ANN201
    """对 IPv4 UDP socket 设置 PMTUDISC_DO（DF=1）。

    设置后内核不会对本 socket 发出的报文做 IP 分片；
    若报文超过路径 MTU，发送将直接失败（EMSGSIZE），由上层按发送失败处理。
    返回是否设置成功（非 Linux 平台可能不支持，调用方应如实记录）。

    接受真实 socket 或 asyncio 的 TransportSocket（鸭子类型）。
    """
    if getattr(sock, "family", None) != socket.AF_INET:
        return False
    try:
        sock.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
        return True
    except (OSError, AttributeError):
        return False


def set_receive_tos(sock) -> bool:  # noqa: ANN001, ANN201
    """让 IPv4 socket 在 recvmsg 时随每个数据报返回 TOS/DSCP 辅助消息。

    Linux 上：
    - 设置 ``IP_RECVTOS=1`` 后，辅助消息类型为 ``IP_TOS``，数据为 1 字节
      完整 TOS（DSCP 在高 6 位）；
    - 若内核支持 ``IP_RECVDSCP``，额外请求只含 6 位 DSCP 的辅助消息。
    返回是否至少启用了一种。
    """
    if getattr(sock, "family", None) != socket.AF_INET:
        return False
    ok = False
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
        ok = True
    except (OSError, AttributeError):
        pass
    if IP_RECVDSCP is not None:
        try:
            sock.setsockopt(socket.IPPROTO_IP, IP_RECVDSCP, 1)
        except (OSError, AttributeError):
            pass
    return ok


def extract_dscp(ancdata: Iterable[Tuple[int, int, bytes]]) -> Optional[int]:
    """从 recvmsg 的辅助数据中提取实收 DSCP（0~63）。

    优先采用 IP_RECVDSCP（纯 6 位 DSCP）；否则从 IP_TOS/IP_RECVTOS 的
    TOS 字节右移 2 位得到 DSCP（ECN 位丢弃）。没有辅助消息时返回 None。
    """
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level != socket.IPPROTO_IP or not cmsg_data:
            continue
        if IP_RECVDSCP is not None and cmsg_type == IP_RECVDSCP:
            return cmsg_data[0] & 0x3F
        # Linux 下 IP_RECVTOS 对应的辅助消息类型是 IP_TOS(=1)；
        # 同时兼容按 IP_RECVTOS 类型上报的平台。
        if cmsg_type in (socket.IP_TOS, socket.IP_RECVTOS):
            return cmsg_data[0] >> 2
    return None


def set_packet_dscp(sock, dscp: int) -> None:  # noqa: ANN001
    """为 socket 的下一次发送设置 DSCP（写 IP_TOS，DSCP 左移 2 位）。"""
    if not 0 <= dscp <= 63:
        raise ValueError(f"DSCP 必须在 0~63 之间，收到 {dscp}")
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, dscp << 2)
