"""本地 UDP 回显端。

行为可通过 API 动态配置：
- ``drop_threshold``: UDP 负载超过该字节数即丢弃（模拟"大包不通"）；
- ``mode = "disconnect"``: 丢弃一切报文（模拟断联）。

每次成功变更配置都会使 ``epoch`` 单调递增。探测任务在开始与结束时比对
epoch：若探测期间配置发生变化，本次结论作废。

另外，回显端按 MTUP 会话编号记录**实收**报文的序号、DSCP 与到达顺序，
供 /docs 的批号查询核对转发结果（记录有界，仅保留最近若干会话）。
接收基于 ``recvmsg``，因此能读到网关转发时保留的 DSCP。
"""
from __future__ import annotations

import asyncio
import socket
import threading
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from .netutil import ANCILLARY_BUF_SIZE, extract_dscp, set_receive_tos
from .packets import MAX_UDP_PAYLOAD, parse_packet

MAX_SESSION_RECORDS = 200  # 内存中保留的会话实收记录上限


class EchoConfig(BaseModel):
    """回显端行为配置。校验失败时调用方不得改动现有状态。"""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["normal", "disconnect"] = Field(
        default="normal",
        description="normal=按阈值丢弃；disconnect=断联，丢弃一切报文",
    )
    drop_threshold: Optional[int] = Field(
        default=None,
        ge=0,
        le=MAX_UDP_PAYLOAD,
        description="UDP 负载超过该字节数即丢弃；null 表示不丢弃",
    )


class EchoState:
    """回显端共享状态（配置 + 世代号）。仅在事件循环内访问，替换是原子的。"""

    def __init__(self) -> None:
        self.config = EchoConfig()
        self.epoch = 0

    def apply(self, cfg: EchoConfig) -> int:
        """应用已通过校验的新配置，返回新 epoch。校验失败时不应调用本方法。"""
        self.config = cfg
        self.epoch += 1
        return self.epoch


@dataclass
class EchoArrival:
    """回显端实收的一个报文（按 MTUP 会话归集）。"""

    seq: int
    dscp: Optional[int]
    size: int
    order: int                  # 该会话内的实收先后顺序（从 1 开始）
    echoed: bool
    drop_detail: Optional[str]
    received_at: datetime


class EchoProtocol(asyncio.DatagramProtocol):
    """回显协议：原样回送合法探测报文，按配置丢弃。

    为读取实收 DSCP，底层改用 ``recvmsg`` + ``loop.add_reader`` 接收；
    对外仍是 asyncio 协议对象（``connection_made`` 等生命周期不变），
    ``echoed`` / ``dropped`` 统计语义与旧实现完全一致。
    """

    def __init__(self, state: EchoState) -> None:
        self.state = state
        self.transport: Optional[asyncio.DatagramTransport] = None
        self._sock: Optional[socket.socket] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self.echoed = 0
        self.dropped = 0
        # session_id -> 实收记录（OrderedDict 保证插入顺序=到达顺序）
        self._sessions: "OrderedDict[UUID, list[EchoArrival]]" = OrderedDict()

    def bind(self, sock: socket.socket, loop: asyncio.AbstractEventLoop) -> None:
        """由 lifespan 调用：绑定已设置 DF/DSCP 接收选项的 socket。"""
        self._sock = sock
        self._loop = loop
        set_receive_tos(sock)
        loop.add_reader(sock.fileno(), self._on_readable)

    def close(self) -> None:
        if self._sock is not None and self._loop is not None:
            self._loop.remove_reader(self._sock.fileno())
            self._sock.close()
            self._sock = None

    def _on_loop_thread(self) -> bool:
        if self._loop is None:
            return False
        try:
            return self._loop is asyncio.get_running_loop()
        except RuntimeError:
            # 调用方不在任何事件循环线程中（如纯同步测试线程）
            return False

    def _call_on_loop(self, fn):
        """把只读访问调度回事件循环线程同步执行（TestClient 的端点在另一线程）。

        用 threading.Event 等待，避免阻塞调用方所在的事件循环。
        """
        assert self._loop is not None
        box: dict = {}

        def _job() -> None:
            try:
                box["value"] = fn()
            except Exception as exc:  # noqa: BLE001
                box["error"] = exc
            finally:
                box["done"].set()

        box["done"] = threading.Event()
        self._loop.call_soon_threadsafe(_job)
        box["done"].wait()
        if "error" in box:
            raise box["error"]
        return box["value"]

    def _on_readable(self) -> None:
        assert self._sock is not None
        while True:
            try:
                data, ancdata, _flags, addr = self._sock.recvmsg(4096, ANCILLARY_BUF_SIZE)
            except BlockingIOError:
                return
            except OSError:
                return
            self._handle(data, addr, extract_dscp(ancdata))

    def _handle(self, data: bytes, addr, recv_dscp: Optional[int]) -> None:  # noqa: ANN001
        cfg = self.state.config
        pkt = parse_packet(data)

        drop_detail: Optional[str] = None
        if cfg.mode == "disconnect":
            drop_detail = "echo_disconnect"
        elif cfg.drop_threshold is not None and len(data) > cfg.drop_threshold:
            drop_detail = f"over_drop_threshold({len(data)}>{cfg.drop_threshold})"
        elif pkt is None:
            drop_detail = "unparseable_mtup"

        if pkt is not None:
            self._record(pkt.session_id, pkt.seq, len(data), recv_dscp, drop_detail is None, drop_detail)

        if drop_detail is not None:
            self.dropped += 1
            return

        assert self._sock is not None
        self._sock.sendto(data, addr)
        self.echoed += 1

    def _record(
        self,
        session_id: UUID,
        seq: int,
        size: int,
        dscp: Optional[int],
        echoed: bool,
        drop_detail: Optional[str],
    ) -> None:
        arrivals = self._sessions.get(session_id)
        if arrivals is None:
            arrivals = []
            self._sessions[session_id] = arrivals
        arrivals.append(
            EchoArrival(
                seq=seq,
                dscp=dscp,
                size=size,
                order=len(arrivals) + 1,
                echoed=echoed,
                drop_detail=drop_detail,
                received_at=datetime.now(timezone.utc),
            )
        )
        while len(self._sessions) > MAX_SESSION_RECORDS:
            self._sessions.popitem(last=False)

    def get_session(self, session_id: UUID) -> Optional[list[EchoArrival]]:
        """线程安全地取某会话的实收记录（返回副本，避免跨线程共享可变列表）。"""
        def _snapshot() -> Optional[list[EchoArrival]]:
            arrivals = self._sessions.get(session_id)
            return list(arrivals) if arrivals is not None else None

        if self._on_loop_thread():
            return _snapshot()
        return self._call_on_loop(_snapshot)

    @property
    def stats(self) -> dict:
        if self._on_loop_thread():
            return {"echoed": self.echoed, "dropped": self.dropped}
        return self._call_on_loop(lambda: {"echoed": self.echoed, "dropped": self.dropped})

    # 兼容 asyncio.DatagramProtocol 的生命周期钩子（本实现不走 create_datagram_endpoint）
    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr) -> None:  # noqa: ANN001 pragma: no cover
        # 保留协议接口；实际接收走 _on_readable/recvmsg
        self._handle(data, addr, None)

    def error_received(self, exc: Exception) -> None:  # pragma: no cover
        pass
