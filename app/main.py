"""FastAPI 入口：探测 API + 本地回显端配置 + 限速转发口。

- ``GET  /``                    服务简介
- ``GET  /echo/config``         查看回显端当前配置与 epoch
- ``PUT  /echo/config``         设置丢弃阈值 / 断联（校验失败保留原状态）
- ``POST /probe``               发起一次探测（默认范围 576~1400 字节）
- ``GET  /probe/{id}``          查询历史探测结论
- ``GET  /probes``              历史探测结论列表
- ``GET  /forward/config``      查看告警 DSCP 规则与世代号
- ``PUT  /forward/config``      修改告警 DSCP（0~63；无效修改保留原规则与队列）
- ``GET  /forward/queue``       查看转发队列当前快照与丢弃统计
- ``POST /forward/batch``       值班员实际发送一批（≤32）带 DSCP 的 MTUP 报文
- ``GET  /forward/batch/{id}``  凭批号查回显端实收情况与网关逐包丢弃原因

交互式文档见 ``/docs``。
"""
from __future__ import annotations

import asyncio
import os
import socket
import uuid
from collections import OrderedDict
from contextlib import asynccontextmanager
from typing import AsyncIterator, Optional

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from .echo_server import EchoConfig, EchoProtocol, EchoState
from .forwarder import (
    DEFAULT_ALARM_DSCP,
    DEFAULT_SEND_INTERVAL_MS,
    QUEUE_CAPACITY,
    BatchRecord,
    BatchSendRequest,
    ForwardConfig,
    Forwarder,
    ForwarderState,
    QueuedPacket,
)
from .netutil import set_dont_fragment
from .prober import ProbeRequest, ProbeResult, Prober

ECHO_HOST = os.environ.get("ECHO_HOST", "0.0.0.0")
ECHO_PORT = int(os.environ.get("ECHO_PORT", "9999"))
PROBE_TARGET_HOST = os.environ.get("PROBE_TARGET_HOST", "127.0.0.1")

# 独立 IPv4 UDP 转发口（默认 0.0.0.0:9998；端口 0 = 由内核分配，便于测试）
FORWARD_HOST = os.environ.get("FORWARD_HOST", "0.0.0.0")
FORWARD_PORT = int(os.environ.get("FORWARD_PORT", "9998"))
# 转发目标：本地回显端
FORWARD_TARGET_HOST = os.environ.get("FORWARD_TARGET_HOST", "127.0.0.1")
FORWARD_TARGET_PORT = int(os.environ.get("FORWARD_TARGET_PORT", str(ECHO_PORT)))
# 相邻发包最小间隔（毫秒），需求固定 200ms；允许环境覆盖仅为测试加速
FORWARD_SEND_INTERVAL_MS = int(os.environ.get("FORWARD_SEND_INTERVAL_MS", str(DEFAULT_SEND_INTERVAL_MS)))

MAX_RESULTS = 200  # 内存中保留的探测结论条数上限


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    state = EchoState()

    # 回显端 socket：设置 DF，回包同样禁止 IP 分片；recvmsg 接收以读取实收 DSCP
    echo_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    set_dont_fragment(echo_sock)
    echo_sock.bind((ECHO_HOST, ECHO_PORT))
    echo_sock.setblocking(False)

    loop = asyncio.get_running_loop()
    echo_protocol = EchoProtocol(state)
    echo_protocol.bind(echo_sock, loop)

    # 限速转发引擎：独立 IPv4 UDP 转发口 → 本地回显端
    forward_state = ForwarderState(alarm_dscp=DEFAULT_ALARM_DSCP)
    forwarder = Forwarder(
        forward_state,
        listen_host=FORWARD_HOST,
        listen_port=FORWARD_PORT,
        echo_target=(FORWARD_TARGET_HOST, FORWARD_TARGET_PORT),
        send_interval_ms=FORWARD_SEND_INTERVAL_MS,
    )
    forward_bound = await forwarder.start()

    app.state.echo_state = state
    app.state.echo_protocol = echo_protocol
    app.state.prober = Prober(state, (PROBE_TARGET_HOST, ECHO_PORT))
    app.state.results = OrderedDict()  # probe_id -> ProbeResult
    app.state.forward_state = forward_state
    app.state.forwarder = forwarder
    app.state.forward_bound = forward_bound
    try:
        yield
    finally:
        await forwarder.close()
        echo_protocol.close()


app = FastAPI(
    title="遥测网关 UDP 最大负载探测与限速转发",
    version="2.0.0",
    description=(
        "## 探测能力\n"
        "- 探测报文带 DF 位（禁止 IP 分片）与本次探测编号，只有对应回包才算成功；\n"
        "- 大包超时/发送失败先用小包复核，小包也失败则报告链路不确定；\n"
        "- 探测期间改动回显端配置会使本次结论作废。\n\n"
        "## 限速转发口（告警优先）\n"
        "- 独立 IPv4 UDP 端口接收原始 MTUP 报文，按**网关实收 DSCP** 识别告警；\n"
        "- 保留 DSCP 转发到本地回显端，相邻发包至少间隔 200ms；\n"
        "- 有告警等候先发告警，同类先到先发；最多积压 16 包，满时新告警可挤掉\n"
        "  最早到达的普通包，其余新包直接丢弃；\n"
        f"- 在 `PUT /forward/config` 修改告警 DSCP（0~63，默认 {DEFAULT_ALARM_DSCP}），"
        "改动生效后尚未发出的包全部按新规则重判，收包次序不变；无效修改保留原规则与队列；\n"
        "- `POST /forward/batch` 可实际发送一批最多 32 个带 DSCP 的报文，"
        "凭批号在 `GET /forward/batch/{id}` 查看回显端实收序号、DSCP、先后顺序与逐包丢弃原因。"
    ),
    lifespan=lifespan,
)


@app.get("/", summary="服务简介")
async def index(request: Request) -> dict:
    bound = request.app.state.forward_bound
    return {
        "service": "telemetry-gateway-udp-probe",
        "docs": "/docs",
        "endpoints": {
            "config": ["GET /echo/config", "PUT /echo/config"],
            "probe": ["POST /probe", "GET /probes", "GET /probe/{probe_id}"],
            "forward": [
                "GET /forward/config",
                "PUT /forward/config",
                "GET /forward/queue",
                "POST /forward/batch",
                "GET /forward/batch/{batch_id}",
            ],
        },
        "forward_listen": {"host": bound[0], "port": bound[1]},
    }


# ---------------------------------------------------------------- 回显端配置


@app.get("/echo/config", summary="查看回显端配置")
async def get_config(request: Request) -> dict:
    state: EchoState = request.app.state.echo_state
    proto: EchoProtocol = request.app.state.echo_protocol
    return {
        "epoch": state.epoch,
        "config": state.config,
        "stats": proto.stats,
    }


@app.put("/echo/config", summary="设置丢弃阈值或断联")
async def put_config(cfg: EchoConfig, request: Request) -> dict:
    # 入参先经 Pydantic 校验；校验失败直接 422，不会进入这里，原状态保持不变
    state: EchoState = request.app.state.echo_state
    epoch = state.apply(cfg)
    return {"epoch": epoch, "config": state.config}


# --------------------------------------------------------------------- 探测


@app.post("/probe", response_model=ProbeResult, summary="发起一次最大负载探测")
async def run_probe(req: ProbeRequest, request: Request) -> ProbeResult:
    prober: Prober = request.app.state.prober
    try:
        result = await prober.probe(req)
    except OSError as exc:
        # 目标地址无法解析/不可达等，探测未能发起
        raise HTTPException(status_code=400, detail=f"无法发起探测: {exc}") from exc
    results: OrderedDict[str, ProbeResult] = request.app.state.results
    results[result.probe_id] = result
    while len(results) > MAX_RESULTS:
        results.popitem(last=False)
    return result


@app.get("/probe/{probe_id}", response_model=ProbeResult, summary="查询历史探测结论")
async def get_probe(probe_id: str, request: Request) -> ProbeResult:
    results: OrderedDict[str, ProbeResult] = request.app.state.results
    try:
        return results[probe_id]
    except KeyError:
        raise HTTPException(status_code=404, detail="probe_id 不存在或已被淘汰") from None


@app.get("/probes", summary="历史探测结论列表")
async def list_probes(request: Request) -> list[dict]:
    results: OrderedDict[str, ProbeResult] = request.app.state.results
    return [
        {
            "probe_id": r.probe_id,
            "status": r.status,
            "max_confirmed_size": r.max_confirmed_size,
            "reason": r.reason,
            "finished_at": r.finished_at,
        }
        for r in reversed(list(results.values()))
    ]


# --------------------------------------------------------------- 限速转发口


class ForwardConfigResponse(BaseModel):
    epoch: int
    alarm_dscp: int = Field(description="当前识别告警的 DSCP（0~63）")
    queue_capacity: int
    send_interval_ms: int


@app.get("/forward/config", response_model=ForwardConfigResponse, summary="查看告警 DSCP 规则")
async def get_forward_config(request: Request) -> ForwardConfigResponse:
    forwarder: Forwarder = request.app.state.forwarder
    return ForwardConfigResponse(
        epoch=forwarder.config_epoch,
        alarm_dscp=forwarder.alarm_dscp,
        queue_capacity=QUEUE_CAPACITY,
        send_interval_ms=FORWARD_SEND_INTERVAL_MS,
    )


@app.put("/forward/config", response_model=ForwardConfigResponse, summary="修改告警 DSCP（0~63）")
async def put_forward_config(cfg: ForwardConfig, request: Request) -> ForwardConfigResponse:
    # Pydantic 已保证 alarm_dscp 在 0~63 且无多余字段；非法请求 422，原状态不动。
    # 规则在选择/挤兑时按当前值现算，因此本调用返回后，队列中所有尚未发出的包
    # 立即按新规则决定谁被挤掉、谁先发，而收包次序保持不变。
    forwarder: Forwarder = request.app.state.forwarder
    epoch = forwarder.apply_config(cfg)
    return ForwardConfigResponse(
        epoch=epoch,
        alarm_dscp=forwarder.alarm_dscp,
        queue_capacity=QUEUE_CAPACITY,
        send_interval_ms=FORWARD_SEND_INTERVAL_MS,
    )


@app.get("/forward/queue", summary="查看转发队列快照与丢弃统计")
async def get_forward_queue(request: Request) -> dict:
    forwarder: Forwarder = request.app.state.forwarder
    return {
        "alarm_dscp": forwarder.alarm_dscp,
        "queue": forwarder.queued_view(),
        "stats": forwarder.stats(),
    }


class BatchSendResponse(BaseModel):
    batch_id: str
    packet_count: int
    forward_listen: dict
    note: str


@app.post("/forward/batch", response_model=BatchSendResponse, summary="发送一批带 DSCP 的 MTUP 报文（≤32）")
async def send_batch(req: BatchSendRequest, request: Request) -> BatchSendResponse:
    forwarder: Forwarder = request.app.state.forwarder
    record: BatchRecord = await forwarder.inject_batch(req.packets)
    bound = request.app.state.forward_bound
    return BatchSendResponse(
        batch_id=str(record.batch_id),
        packet_count=len(record.packets),
        forward_listen={"host": bound[0], "port": bound[1]},
        note="报文已注入转发口并完成准入判定；用 GET /forward/batch/{batch_id} 查看最终去留与回显端实收情况",
    )


def _packet_outcome(pkt: QueuedPacket, is_alarm: bool) -> dict:
    if pkt.sent_at is not None:
        status = "forwarded"
        drop_reason: Optional[str] = None
    elif pkt.drop_reason is not None:
        status = "dropped"
        drop_reason = pkt.drop_reason
    else:
        # 已准入但仍在转发队列中等待限速发送
        status = "queued"
        drop_reason = None
    return {
        "seq_in_batch": pkt.seq_in_batch,
        "arrival_seq": pkt.arrival_seq,
        "size": len(pkt.data),
        "dscp_sent": pkt.recv_dscp,
        "classified_as": "alarm" if is_alarm else "normal",
        "status": status,
        "drop_reason": drop_reason,
        "received_at": pkt.received_at,
        "sent_at": pkt.sent_at,
        "dropped_at": pkt.dropped_at,
        "sent_dscp": pkt.sent_dscp,
    }


@app.get("/forward/batch/{batch_id}", summary="凭批号查询回显端实收与网关逐包丢弃原因")
async def get_batch(batch_id: str, request: Request) -> dict:
    try:
        bid = uuid.UUID(batch_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="batch_id 不是合法 UUID") from None

    forwarder: Forwarder = request.app.state.forwarder
    echo_proto: EchoProtocol = request.app.state.echo_protocol
    record = forwarder.get_batch(bid)
    if record is None:
        raise HTTPException(status_code=404, detail="batch_id 不存在或已被淘汰")

    # 回显端按 MTUP 会话（=批号）记录实收报文
    echo_arrivals = echo_proto.get_session(bid) or []
    echo_view = [
        {
            "order": a.order,
            "seq": a.seq,
            "dscp": a.dscp,
            "size": a.size,
            "echoed": a.echoed,
            "drop_detail": a.drop_detail,
            "received_at": a.received_at,
        }
        for a in echo_arrivals
    ]

    return {
        "batch_id": str(bid),
        "alarm_dscp_now": forwarder.alarm_dscp,
        "packets": [
            _packet_outcome(pkt, forwarder.is_alarm(pkt)) for pkt in record.packets
        ],
        "echo_received": {
            "count": len(echo_view),
            # 回显端实收的先后顺序（order 升序）及每个报文的序号与 DSCP
            "arrivals": echo_view,
        },
        "stats": forwarder.stats(),
    }
