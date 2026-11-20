"""上报链路限速转发引擎（独立 IPv4 UDP 转发口）。

职责：
- 在独立 IPv4 UDP 端口接收原始 MTUP 报文，依据**网关实收 DSCP** 识别告警；
- 向本地回显端转发原始报文，并保留 DSCP（逐包写 IP_TOS）；
- 相邻发包至少间隔 200ms；有告警等候时先发告警，同类严格先到先发（FIFO）；
- 最多积压 16 包；队列满时：
  - 新告警可挤掉**最早到达的普通包**（被挤包记录丢弃原因）；
  - 其余新包（队列全是告警时的新告警、以及任何新普通包）直接丢弃；
- 告警 DSCP 可在 /docs 动态修改（0~63，默认 46）；改动生效后，所有
  **尚未发出的包**立即按新规则重新分类，据此决定谁被挤掉、谁先发，
  收包次序保持不变；无效修改保留原规则与队列。

所有状态只在事件循环线程内访问，无需加锁。
"""
from __future__ import annotations

import asyncio
import socket
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Deque, Optional

from pydantic import BaseModel, ConfigDict, Field

from .netutil import ANCILLARY_BUF_SIZE, extract_dscp, set_packet_dscp, set_receive_tos
from .packets import HEADER_SIZE, MAX_UDP_PAYLOAD, build_packet, parse_packet

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

QUEUE_CAPACITY = 16          # 最多积压 16 包
DEFAULT_ALARM_DSCP = 46      # EF
DEFAULT_SEND_INTERVAL_MS = 200
MAX_BATCH_PACKETS = 32       # 一批最多 32 个报文
MAX_BATCH_RECORDS = 100      # 内存保留的批号记录上限


# ---------------------------------------------------------------------------
# 丢弃原因（逐包记录，供 /forward/batch/{id} 查询）
# ---------------------------------------------------------------------------

class DropReason:
    QUEUE_FULL_DROPPED = "queue_full_dropped"
    # 队列满且为新普通包：无位可挤，直接丢弃
    EVICTED_BY_ALARM = "evicted_by_alarm"
    # 队列满且为新告警：挤掉最早到达的普通包（记在被挤掉的普通包上）
    SEND_ERROR = "send_error"
    # 向回显端转发时底层发送失败（如 EMSGSIZE）


# ---------------------------------------------------------------------------
# API 模型
# ---------------------------------------------------------------------------

class ForwardConfig(BaseModel):
    """告警 DSCP 配置。校验失败时调用方不得改动现有状态。"""

    model_config = ConfigDict(extra="forbid")

    alarm_dscp: int = Field(
        ge=0,
        le=63,
        description="识别告警的 DSCP 值（0~63，默认 46/EF）；改动生效后队列中尚未发出的包立即按新规则分类",
    )


class BatchPacketSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dscp: int = Field(ge=0, le=63, description="该报文发送时打上的 DSCP")
    size: int = Field(
        default=64,
        ge=HEADER_SIZE,
        le=MAX_UDP_PAYLOAD,
        description="MTUP 报文总长（字节，含 28 字节头）",
    )


class BatchSendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    packets: list[BatchPacketSpec] = Field(
        min_length=1,
        max_length=MAX_BATCH_PACKETS,
        description="本批报文（1~32 个），序号按数组顺序从 1 开始",
    )


# ---------------------------------------------------------------------------
# 内部数据结构
# ---------------------------------------------------------------------------

@dataclass
class QueuedPacket:
    """一份待转发的报文及其收包元数据。队列顺序即收包次序，永不重排。"""

    arrival_seq: int                 # 网关全局收包序号（单调递增）
    data: bytes                      # 原始 MTUP 报文
    recv_dscp: int                   # 网关实收 DSCP
    batch_id: Optional[uuid.UUID]    # 所属批号；非 /docs 批次注入的为 None
    seq_in_batch: Optional[int]      # 批内序号（MTUP 头中的 seq）
    received_at: datetime
    enqueued: bool = False           # 最终是否进入队列（False=收包即丢弃）
    drop_reason: Optional[str] = None
    dropped_at: Optional[datetime] = None
    sent_at: Optional[datetime] = None
    sent_dscp: Optional[int] = None


@dataclass
class BatchRecord:
    batch_id: uuid.UUID
    packets: list[QueuedPacket] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 配置与队列状态
# ---------------------------------------------------------------------------

class ForwarderState:
    """转发器共享状态：告警规则（带 epoch）+ 有界队列 + 批号记录。"""

    def __init__(self, alarm_dscp: int = DEFAULT_ALARM_DSCP) -> None:
        self._alarm_dscp = alarm_dscp
        self.epoch = 0  # 每次成功修改告警 DSCP 单调递增

    @property
    def alarm_dscp(self) -> int:
        return self._alarm_dscp

    def apply_config(self, cfg: ForwardConfig) -> int:
        """应用已通过校验的新配置。

        不复制、不重排队列：包上保存的是收包时的 DSCP，是否告警在选择/
        挤兑时按当前规则现算，因此规则一改，所有尚未发出的包立即按新规则
        决定谁被挤掉、谁先发，而收包次序保持不变。
        """
        if cfg.alarm_dscp != self._alarm_dscp:
            self._alarm_dscp = cfg.alarm_dscp
            self.epoch += 1
        return self.epoch

    def is_alarm(self, pkt: QueuedPacket) -> bool:
        return pkt.recv_dscp == self._alarm_dscp


class Forwarder:
    """限速转发引擎：独立接收 socket + 独立发送 socket + 节拍协程。"""

    def __init__(
        self,
        state: ForwarderState,
        listen_host: str,
        listen_port: int,
        echo_target: tuple[str, int],
        send_interval_ms: int = DEFAULT_SEND_INTERVAL_MS,
    ) -> None:
        self._state = state
        self._listen_host = listen_host
        self._listen_port = listen_port
        self._echo_target = echo_target
        self._interval = send_interval_ms / 1000.0

        self._queue: Deque[QueuedPacket] = deque()
        self._records: dict[uuid.UUID, BatchRecord] = {}
        # 注入 socket 的本地来源端口 -> 批号，用于把转发口实收包关联回批次
        self._batch_sources: dict[int, uuid.UUID] = {}
        self._arrival_counter = 0

        # 节拍器唤醒事件：新包入队或配置变更时唤醒，避免空等到下一个节拍
        self._wakeup = asyncio.Event()
        self._task: Optional[asyncio.Task] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        # 暂停节拍（仅测试用）：为 True 时 _pump 只入队不发送，便于确定性验证队列
        self._paused = False

        self._recv_sock: Optional[socket.socket] = None
        self._send_sock: Optional[socket.socket] = None

        # 统计
        self.received = 0
        self.forwarded = 0
        self.dropped_full = 0
        self.dropped_evicted = 0
        self.dropped_send_error = 0

    # ------------------------------------------------------------- 生命周期

    async def start(self) -> tuple[str, int]:
        """绑定独立 IPv4 UDP 转发口并启动节拍协程，返回实际绑定地址。"""
        loop = asyncio.get_running_loop()
        self._loop = loop

        recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        recv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # 网关必须看到发送方实际打的 DSCP
        set_receive_tos(recv_sock)
        recv_sock.bind((self._listen_host, self._listen_port))
        recv_sock.setblocking(False)
        self._recv_sock = recv_sock
        loop.add_reader(recv_sock.fileno(), self._on_readable)

        # 独立发送 socket：逐包设置 DSCP，向本地回显端转发
        self._send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._send_sock.setblocking(False)

        self._task = loop.create_task(self._pump(), name="forwarder-pump")
        return recv_sock.getsockname()

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        if self._recv_sock is not None:
            self._loop.remove_reader(self._recv_sock.fileno())
            self._recv_sock.close()
            self._recv_sock = None
        if self._send_sock is not None:
            self._send_sock.close()
            self._send_sock = None

    @property
    def listen_address(self) -> Optional[tuple[str, int]]:
        return self._recv_sock.getsockname() if self._recv_sock is not None else None

    # ------------------------------------------------------------- 接收路径

    def _on_readable(self) -> None:
        """转发口可读：收尽已到达的数据报，按实收 DSCP 入队/丢弃。"""
        assert self._recv_sock is not None
        while True:
            try:
                data, ancdata, _flags, addr = self._recv_sock.recvmsg(4096, ANCILLARY_BUF_SIZE)
            except BlockingIOError:
                return
            except OSError:
                return
            dscp = extract_dscp(ancdata)
            # 仅 /docs 批次注入的来源端口能关联到批号；外部上报一律为 None
            batch_id = self._batch_sources.get(addr[1])
            seq_in_batch = None
            if batch_id is not None:
                parsed = parse_packet(data)
                if parsed is not None and parsed.session_id == batch_id:
                    seq_in_batch = parsed.seq
            self._admit(
                data,
                0 if dscp is None else dscp,
                batch_id=batch_id,
                seq_in_batch=seq_in_batch,
            )

    def _admit(
        self,
        data: bytes,
        recv_dscp: int,
        batch_id: Optional[uuid.UUID],
        seq_in_batch: Optional[int],
    ) -> QueuedPacket:
        """收包准入：实现 16 包有界队列与告警挤兑规则。"""
        self._arrival_counter += 1
        pkt = QueuedPacket(
            arrival_seq=self._arrival_counter,
            data=data,
            recv_dscp=recv_dscp,
            batch_id=batch_id,
            seq_in_batch=seq_in_batch,
            received_at=datetime.now(timezone.utc),
        )
        self.received += 1
        if batch_id is not None:
            # 批号记录由 _inject_batch 预先登记；这里只追加，切勿 setdefault
            # 新建对象，否则注入协程持有的 record 与实际写入的不是同一个
            record = self._records.get(batch_id)
            if record is not None:
                record.packets.append(pkt)

        if len(self._queue) < QUEUE_CAPACITY:
            self._queue.append(pkt)
            pkt.enqueued = True
            self._wakeup.set()
            return pkt

        # 队列已满（deque 顺序即收包次序）
        if self._state.is_alarm(pkt):
            # 新告警：挤掉最早到达的普通包；队列里全是告警则无处可挤
            victim = next((q for q in self._queue if not self._state.is_alarm(q)), None)
            if victim is None:
                pkt.drop_reason = DropReason.QUEUE_FULL_DROPPED
                pkt.dropped_at = datetime.now(timezone.utc)
                self.dropped_full += 1
                return pkt
            self._queue.remove(victim)
            victim.enqueued = False
            victim.drop_reason = DropReason.EVICTED_BY_ALARM
            victim.dropped_at = datetime.now(timezone.utc)
            self.dropped_evicted += 1
            # 新告警顶到队尾，收包次序不变
            self._queue.append(pkt)
            pkt.enqueued = True
            self._wakeup.set()
            return pkt

        # 新普通包：直接丢弃
        pkt.drop_reason = DropReason.QUEUE_FULL_DROPPED
        pkt.dropped_at = datetime.now(timezone.utc)
        self.dropped_full += 1
        return pkt

    # ------------------------------------------------------------- 发送节拍

    def _pick_next(self) -> Optional[QueuedPacket]:
        """选下一个待发包：有告警先发告警，同类严格先到先发。

        告警判定按当前 alarm_dscp 现算，因此配置修改后队列立即按新规则排序，
        而 deque 内的收包次序保持不变。
        """
        for pkt in self._queue:
            if self._state.is_alarm(pkt):
                return pkt
        return self._queue[0] if self._queue else None

    async def _pump(self) -> None:
        """节拍协程：保证相邻发包至少间隔 200ms，并按优先级发包。"""
        last_send = 0.0
        while True:
            if self._paused:
                # 测试暂停：不发送，等待恢复
                self._wakeup.clear()
                await self._wakeup.wait()
                last_send = 0.0
                continue
            pkt = self._pick_next()
            if pkt is None:
                # 队列空：等待入队/配置变更唤醒
                self._wakeup.clear()
                if self._pick_next() is None:
                    await self._wakeup.wait()
                last_send = 0.0  # 空闲后首包不再受 200ms 限制
                continue

            # 与上一次发送保持至少 _interval 的间隔
            now = time.monotonic()
            wait = self._interval - (now - last_send)
            if wait > 0:
                deadline = now + wait
                while True:
                    self._wakeup.clear()
                    # 等待期间若有新包入队/规则变更/暂停，被唤醒后**重新选包**：
                    # 这样等待窗口内到达的告警能在本节拍抢占普通包先发
                    if self._paused:
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    try:
                        await asyncio.wait_for(self._wakeup.wait(), timeout=remaining)
                    except asyncio.TimeoutError:
                        break
                if self._paused:
                    continue
                # 唤醒或超时后回到循环顶部，按最新队列与规则重新选包
                continue

            self._send(pkt)
            last_send = time.monotonic()

    def _send(self, pkt: QueuedPacket) -> None:
        assert self._send_sock is not None
        try:
            # 保留 DSCP：用收包时识别到的 DSCP 重新打标
            set_packet_dscp(self._send_sock, pkt.recv_dscp)
            self._send_sock.sendto(pkt.data, self._echo_target)
        except OSError as exc:
            self._queue.remove(pkt)
            pkt.enqueued = False
            pkt.drop_reason = DropReason.SEND_ERROR
            pkt.dropped_at = datetime.now(timezone.utc)
            self.dropped_send_error += 1
            self._record_send_error_detail(pkt, exc)
            return
        self._queue.remove(pkt)
        pkt.sent_at = datetime.now(timezone.utc)
        pkt.sent_dscp = pkt.recv_dscp
        self.forwarded += 1

    @staticmethod
    def _record_send_error_detail(pkt: QueuedPacket, exc: OSError) -> None:
        pkt.drop_reason = f"{DropReason.SEND_ERROR}: {type(exc).__name__}: {exc}"

    # ------------------------------------------------------------- /docs 注入

    def _on_loop_thread(self) -> bool:
        if self._loop is None:
            return False
        try:
            return self._loop is asyncio.get_running_loop()
        except RuntimeError:
            # 调用方不在任何事件循环线程中（如纯同步测试线程）
            return False

    async def inject_batch(self, specs: list[BatchPacketSpec]) -> BatchRecord:
        """线程安全的批次注入（见 ``_inject_batch``）。

        已在事件循环线程则直接执行；否则（如 TestClient 的 portal 线程）
        调度回循环线程，并用 ``wrap_future`` 非阻塞等待——不能用
        ``concurrent.futures.result()``，那会阻塞 portal 循环导致完成通知
        无法投递。保证所有状态修改只发生在服务事件循环线程。
        """
        if self._on_loop_thread():
            return await self._inject_batch(specs)
        concurrent_future = asyncio.run_coroutine_threadsafe(
            self._inject_batch(specs), self._loop
        )
        return await asyncio.wrap_future(concurrent_future)

    async def _inject_batch(self, specs: list[BatchPacketSpec]) -> BatchRecord:
        """值班员从 /docs 实际发送一批（≤32）带 DSCP 的 MTUP 报文。

        报文经真实 IPv4 UDP 发往本机转发口，与外部上报走完全相同的收包、
        分类、排队与转发路径，批号贯穿全程供事后查询。必须在事件循环线程调用。
        """
        record = BatchRecord(batch_id=uuid.uuid4())
        batch_id = record.batch_id
        self._records[batch_id] = record
        # 有界保留批号记录
        while len(self._records) > MAX_BATCH_RECORDS:
            oldest = next(iter(self._records))
            self._records.pop(oldest)

        # 非阻塞 socket，在事件循环线程直接 sendto：
        # - 不能用 loop.sock_sendto，uvloop 未实现；
        # - 也不用 run_in_executor（逐包调度太慢，会让批次注入本身超过限速节拍）；
        # - UDP loopback 发送只是入内核队列，非阻塞 sendto 不会因对端而阻塞，
        #   仅在极端情况下可能 EAGAIN，那时退化为 executor 发送兜底。
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        # 绑定临时本地端口：转发口按来源端口把报文关联回本批号
        sock.bind(("127.0.0.1", 0))
        source_port = sock.getsockname()[1]
        self._batch_sources[source_port] = batch_id
        loop = asyncio.get_running_loop()
        try:
            assert self._recv_sock is not None
            target = self._recv_sock.getsockname()
            for idx, spec in enumerate(specs, start=1):
                payload = build_packet(batch_id, idx, spec.size)
                set_packet_dscp(sock, spec.dscp)
                # 经真实网络栈送达转发口（loopback 同样会保留 TOS）
                try:
                    sock.sendto(payload, target)
                except BlockingIOError:
                    # 内核发送缓冲瞬时占满（极小概率）：让出后用 executor 兜底
                    await asyncio.sleep(0)
                    await loop.run_in_executor(None, sock.sendto, payload, target)
            # 等待转发口收包回调把本批全部报文准入完毕（add_reader 回调在
            # 本协程让出事件循环后运行），保证返回时每包都有明确的排队/丢弃结论
            deadline = time.monotonic() + 5.0
            while len(record.packets) < len(specs) and time.monotonic() < deadline:
                await asyncio.sleep(0.005)
        finally:
            self._batch_sources.pop(source_port, None)
            sock.close()
        # 此时所有报文均已被 _on_readable 准入并写入 record
        return record

    def _call_on_loop(self, fn):
        """把只读访问调度回事件循环线程同步执行，保证状态的单线程归属。

        用 threading.Event 等待：调用方可能在另一个事件循环线程
        （如 TestClient 的 portal 线程），不能用 future.result() 阻塞该循环，
        否则服务循环的完成回调无处投递。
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

    def get_batch(self, batch_id: uuid.UUID) -> Optional[BatchRecord]:
        """线程安全的批号查询。"""
        if self._on_loop_thread():
            return self._records.get(batch_id)
        return self._call_on_loop(lambda: self._records.get(batch_id))

    # ------------------------------------------------------------- 状态快照

    def queued_view(self) -> list[dict]:
        """线程安全的队列快照（按收包次序），供 /docs 观察。"""
        if self._on_loop_thread():
            return self._queued_view()
        return self._call_on_loop(self._queued_view)

    def _queued_view(self) -> list[dict]:
        return [
            {
                "arrival_seq": p.arrival_seq,
                "recv_dscp": p.recv_dscp,
                "is_alarm": self._state.is_alarm(p),
                "batch_id": str(p.batch_id) if p.batch_id is not None else None,
                "seq_in_batch": p.seq_in_batch,
                "size": len(p.data),
                "received_at": p.received_at,
            }
            for p in self._queue
        ]

    def stats(self) -> dict:
        if self._on_loop_thread():
            return self._stats()
        return self._call_on_loop(self._stats)

    def _stats(self) -> dict:
        return {
            "received": self.received,
            "forwarded": self.forwarded,
            "queued": len(self._queue),
            "queue_capacity": QUEUE_CAPACITY,
            "dropped": {
                "queue_full_dropped": self.dropped_full,
                "evicted_by_alarm": self.dropped_evicted,
                "send_error": self.dropped_send_error,
            },
        }

    def is_alarm(self, pkt: QueuedPacket) -> bool:
        """线程安全的告警判定（按当前规则现算）。"""
        if self._on_loop_thread():
            return self._state.is_alarm(pkt)
        return self._call_on_loop(lambda: self._state.is_alarm(pkt))

    # ------------------------------------------------------------- 规则访问

    @property
    def alarm_dscp(self) -> int:
        if self._on_loop_thread():
            return self._state.alarm_dscp
        return self._call_on_loop(lambda: self._state.alarm_dscp)

    @property
    def config_epoch(self) -> int:
        if self._on_loop_thread():
            return self._state.epoch
        return self._call_on_loop(lambda: self._state.epoch)

    def apply_config(self, cfg: ForwardConfig) -> int:
        """线程安全地应用新告警规则，返回新 epoch。

        规则在选择/挤兑时按当前值现算，因此本调用返回后，队列中所有尚未
        发出的包立即按新规则决定谁被挤掉、谁先发，而收包次序保持不变。
        """
        if self._on_loop_thread():
            return self._state.apply_config(cfg)
        return self._call_on_loop(lambda: self._state.apply_config(cfg))

    def set_paused(self, paused: bool) -> None:
        """暂停/恢复发送节拍（仅测试用），线程安全。"""
        def _apply() -> None:
            self._paused = paused
            self._wakeup.set()

        if self._on_loop_thread():
            _apply()
        else:
            self._call_on_loop(_apply)
