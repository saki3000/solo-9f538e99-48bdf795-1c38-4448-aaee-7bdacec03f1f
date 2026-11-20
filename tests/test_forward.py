"""限速转发口端到端测试：真实 IPv4 UDP + recvmsg DSCP + TestClient。

覆盖需求：
- 独立 IPv4 UDP 转发口，按网关实收 DSCP 识别告警，保留 DSCP 转发到本地回显端；
- 相邻发包至少间隔 200ms（用例用 FORWARD_SEND_INTERVAL_MS 加速但仍校验间隔）；
- 有告警先发告警，同类先到先发（FIFO）；
- 最多积压 16 包，满时新告警挤掉最早普通包，其余新包直接丢弃；
- /docs 动态改告警 DSCP（0~63，默认 46），未发出的包全部按新规则重判、次序不变；
  无效修改保留原规则与队列；
- /docs 一批最多 32 个带 DSCP 报文，凭批号查回显端实收序号/DSCP/顺序与逐包丢弃原因；
- 原回显端与 /probe 不受影响（见 test_api.py）。
"""
from __future__ import annotations

import os
import time
import uuid

import pytest

# 加速节拍但保持“相邻发包有最小间隔”的语义；0 端口避免本机端口冲突
os.environ.setdefault("FORWARD_PORT", "0")
os.environ.setdefault("FORWARD_SEND_INTERVAL_MS", "20")

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from app.forwarder import QUEUE_CAPACITY, DEFAULT_ALARM_DSCP  # noqa: E402


@pytest.fixture()
def client():
    # 每个用例一套全新 lifespan：转发队列、批号记录、回显端记录全部重置
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def paused(client):
    """暂停转发节拍，便于确定性地构造满队列/挤兑场景；用例结束自动恢复排空。"""
    fwd = client.app.state.forwarder
    fwd.set_paused(True)
    yield client
    fwd.set_paused(False)


def send_batch(client, dscps, size=64):
    r = client.post(
        "/forward/batch",
        json={"packets": [{"dscp": d, "size": size} for d in dscps]},
    )
    assert r.status_code == 200, r.text
    return r.json()["batch_id"]


def wait_drain(client, timeout=10):
    t0 = time.time()
    while time.time() - t0 < timeout:
        q = client.get("/forward/queue").json()
        st = q["stats"]
        if st["queued"] == 0 and st["forwarded"] + sum(st["dropped"].values()) == st["received"]:
            return
        time.sleep(0.02)
    raise RuntimeError("转发队列排空超时")


def batch_view(client, bid):
    r = client.get(f"/forward/batch/{bid}")
    assert r.status_code == 200, r.text
    return r.json()


# --------------------------------------------------------------- 配置与文档


class TestForwardConfig:
    def test_default_alarm_dscp_is_46(self, client):
        body = client.get("/forward/config").json()
        assert body["alarm_dscp"] == DEFAULT_ALARM_DSCP == 46
        assert body["queue_capacity"] == QUEUE_CAPACITY == 16
        assert body["send_interval_ms"] == 20
        assert body["epoch"] == 0

    @pytest.mark.parametrize("bad", [64, -1, "x", 1.5, None, {"v": 1}])
    def test_invalid_config_keeps_rule_and_queue(self, paused, bad):
        client = paused
        # 先制造在途队列
        send_batch(client, [0, 10, 46])
        before = client.get("/forward/queue").json()
        r = client.put("/forward/config", json={"alarm_dscp": bad})
        assert r.status_code == 422
        after = client.get("/forward/queue").json()
        # 原规则与队列都保持不变
        assert client.get("/forward/config").json()["alarm_dscp"] == 46
        assert [p["arrival_seq"] for p in after["queue"]] == [
            p["arrival_seq"] for p in before["queue"]
        ]
        assert after["stats"] == before["stats"]
        # 多余字段也拒绝
        assert client.put("/forward/config", json={"alarm_dscp": 10, "extra": 1}).status_code == 422

    def test_valid_change_increments_epoch_and_reclassifies(self, paused):
        client = paused
        send_batch(client, [10, 10, 10])
        q = client.get("/forward/queue").json()
        assert all(p["is_alarm"] is False for p in q["queue"])
        order_before = [p["arrival_seq"] for p in q["queue"]]

        r = client.put("/forward/config", json={"alarm_dscp": 10})
        assert r.status_code == 200
        assert r.json()["epoch"] == 1
        assert r.json()["alarm_dscp"] == 10

        q2 = client.get("/forward/queue").json()
        assert all(p["is_alarm"] is True for p in q2["queue"])
        # 收包次序保持不变
        assert [p["arrival_seq"] for p in q2["queue"]] == order_before

    def test_same_value_does_not_increment_epoch(self, client):
        e0 = client.get("/forward/config").json()["epoch"]
        e1 = client.put("/forward/config", json={"alarm_dscp": 46}).json()["epoch"]
        assert e1 == e0


# --------------------------------------------------------------- 队列与挤兑


class TestQueueAdmission:
    def test_queue_caps_at_16_and_new_normal_dropped(self, paused):
        client = paused
        bid = send_batch(client, [0] * 18)
        q = client.get("/forward/queue").json()
        assert q["stats"]["queued"] == 16
        view = batch_view(client, bid)
        dropped = [(p["seq_in_batch"], p["drop_reason"]) for p in view["packets"] if p["drop_reason"]]
        assert dropped == [(17, "queue_full_dropped"), (18, "queue_full_dropped")]
        # 队列里严格按收包次序保留前 16 个
        assert [p["seq_in_batch"] for p in view["packets"][:16]] == list(range(1, 17))

    def test_new_alarm_evicts_earliest_normal(self, paused):
        client = paused
        bid_base = send_batch(client, [0] * 16)
        assert client.get("/forward/queue").json()["stats"]["queued"] == 16

        bid_new = send_batch(client, [0, 46])  # 一个普通 + 一个告警
        view_new = batch_view(client, bid_new)
        # 新普通包：满队列直接丢弃
        assert view_new["packets"][0]["drop_reason"] == "queue_full_dropped"
        # 新告警：成功入队（暂停期间 drop_reason 为 None 表示在排队）
        assert view_new["packets"][1]["drop_reason"] is None

        # 最早到达的普通包（批内 seq=1）被挤掉
        view_base = batch_view(client, bid_base)
        evicted = [(p["seq_in_batch"], p["drop_reason"]) for p in view_base["packets"] if p["drop_reason"]]
        assert evicted == [(1, "evicted_by_alarm")]

        q = client.get("/forward/queue").json()
        assert q["stats"]["queued"] == 16
        # 新告警顶到队尾，收包次序未被重排
        assert q["queue"][-1]["recv_dscp"] == 46
        assert q["queue"][-1]["is_alarm"] is True
        assert q["stats"]["dropped"]["evicted_by_alarm"] == 1

    def test_alarm_cannot_evict_when_queue_all_alarms(self, paused):
        client = paused
        send_batch(client, [46] * 16)
        assert client.get("/forward/queue").json()["stats"]["queued"] == 16
        bid = send_batch(client, [46])
        view = batch_view(client, bid)
        assert view["packets"][0]["drop_reason"] == "queue_full_dropped"
        assert client.get("/forward/queue").json()["stats"]["queued"] == 16

    def test_eviction_uses_latest_rule_after_reconfig(self, paused):
        client = paused
        # 规则改为 DSCP=20 才是告警；先压 16 个 DSCP=0 普通包
        client.put("/forward/config", json={"alarm_dscp": 20})
        send_batch(client, [0] * 16)
        assert client.get("/forward/queue").json()["stats"]["queued"] == 16
        # DSCP=46 现在是普通包，满队列应直接丢弃，不能挤兑
        bid_normal = send_batch(client, [46])
        assert batch_view(client, bid_normal)["packets"][0]["drop_reason"] == "queue_full_dropped"
        # DSCP=20 是新规则下的告警，可以挤掉最早的普通包
        bid_alarm = send_batch(client, [20])
        assert batch_view(client, bid_alarm)["packets"][0]["drop_reason"] is None
        q = client.get("/forward/queue").json()
        assert q["queue"][-1]["is_alarm"] is True and q["queue"][-1]["recv_dscp"] == 20


# --------------------------------------------------------------- 调度与转发


class TestScheduling:
    def test_alarm_first_within_class_fifo_and_dscp_preserved(self, client):
        # 到达顺序：普通1,2,3，告警4,5，普通6
        bid = send_batch(client, [0, 0, 0, 46, 46, 0])
        wait_drain(client)
        view = batch_view(client, bid)
        # 网关全部转发成功，逐包保留原 DSCP
        assert all(p["status"] == "forwarded" for p in view["packets"])
        assert [p["sent_dscp"] for p in view["packets"]] == [0, 0, 0, 46, 46, 0]

        # 回显端实收顺序：告警 4、5 先发，其余按 FIFO：1,2,3,6
        arrivals = view["echo_received"]["arrivals"]
        assert [(a["seq"], a["dscp"]) for a in arrivals] == [
            (4, 46), (5, 46), (1, 0), (2, 0), (3, 0), (6, 0),
        ]
        # 回显端记录的先后顺序号严格递增
        assert [a["order"] for a in arrivals] == [1, 2, 3, 4, 5, 6]
        assert view["echo_received"]["count"] == 6

    def test_send_pacing_respects_min_interval(self, client):
        from datetime import datetime

        bid = send_batch(client, [0, 0, 0, 0])
        wait_drain(client)
        view = batch_view(client, bid)
        sent = [datetime.fromisoformat(p["sent_at"]) for p in view["packets"]]
        gaps = [
            (sent[i] - sent[i - 1]).total_seconds() * 1000
            for i in range(1, len(sent))
        ]
        # 配置节拍 20ms，留足计时余量
        assert min(gaps) >= 18, gaps

    def test_first_packet_after_idle_not_delayed(self, client):
        # 队列空闲后，第一个包应立即发出而非再等一个节拍
        t0 = time.monotonic()
        bid = send_batch(client, [46])
        wait_drain(client)
        elapsed_ms = (time.monotonic() - t0) * 1000
        view = batch_view(client, bid)
        assert view["packets"][0]["status"] == "forwarded"
        assert elapsed_ms < 200


# --------------------------------------------------------------- 批次接口


class TestBatchApi:
    def test_batch_limit_32_and_validation(self, client):
        ok = send_batch(client, [0] * 32)
        assert client.get(f"/forward/batch/{ok}").status_code == 200
        # 超过 32 个
        r = client.post("/forward/batch", json={"packets": [{"dscp": 0}] * 33})
        assert r.status_code == 422
        # 空批次
        assert client.post("/forward/batch", json={"packets": []}).status_code == 422
        # DSCP 越界
        assert client.post("/forward/batch", json={"packets": [{"dscp": 64}]}).status_code == 422
        assert client.post("/forward/batch", json={"packets": [{"dscp": -1}]}).status_code == 422
        # 多余字段
        assert client.post(
            "/forward/batch", json={"packets": [{"dscp": 0, "extra": 1}]}
        ).status_code == 422

    def test_unknown_and_malformed_batch_id_404(self, client):
        assert client.get(f"/forward/batch/{uuid.uuid4()}").status_code == 404
        assert client.get("/forward/batch/not-a-uuid").status_code == 404

    def test_batch_view_contains_drop_reasons_and_echo(self, paused):
        client = paused
        send_batch(client, [0] * 16)
        bid = send_batch(client, [0, 46])
        view = batch_view(client, bid)
        assert view["alarm_dscp_now"] == 46
        statuses = {(p["seq_in_batch"], p["drop_reason"]) for p in view["packets"]}
        assert (1, "queue_full_dropped") in statuses
        assert any(p["classified_as"] == "alarm" for p in view["packets"])
        assert "stats" in view and "echo_received" in view


# --------------------------------------------------------------- DSCP 收发原语


class TestDscpPrimitives:
    def test_extract_dscp_from_tos_ancdata(self):
        import socket
        from app.netutil import extract_dscp

        # Linux IP_RECVTOS 上报类型为 IP_TOS，数据为完整 TOS 字节
        anc = [(socket.IPPROTO_IP, socket.IP_TOS, bytes([46 << 2 | 0x03]))]
        assert extract_dscp(anc) == 46  # ECN 位被丢弃
        anc0 = [(socket.IPPROTO_IP, socket.IP_TOS, bytes([0]))]
        assert extract_dscp(anc0) == 0
        assert extract_dscp([]) is None

    def test_set_packet_dscp_validation(self):
        from app.netutil import set_packet_dscp

        class FakeSock:
            def __init__(self):
                self.tos = None

            def setsockopt(self, level, opt, val):
                self.tos = val

        s = FakeSock()
        set_packet_dscp(s, 46)
        assert s.tos == 46 << 2
        set_packet_dscp(s, 63)
        assert s.tos == 63 << 2
        with pytest.raises(ValueError):
            set_packet_dscp(s, 64)
