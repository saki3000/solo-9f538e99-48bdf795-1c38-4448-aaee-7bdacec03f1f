# 遥测网关：UDP 最大负载探测 + 限速转发（告警优先）

本服务提供两项值班能力：

1. **UDP 最大负载探测**：小包能到回显端、大包却超时？用 FastAPI + asyncio
   的探测 API 与本地回显端确认可用的最大 UDP 负载，默认范围 **576～1400 字节**，
   二分搜索收敛，当次返回最大确认长度、各次探测结果及无法判定原因。
2. **上报链路限速转发（告警优先）**：独立 IPv4 UDP 转发口接收原始 MTUP 报文，
   按**网关实收 DSCP** 识别告警，保留 DSCP 转发到本地回显端；200ms 限速、
   告警先发、16 包有界队列、满队告警挤兑，并可在 `/docs` 动态调整告警 DSCP、
   实际发批验证与逐包追溯。

## 快速开始

### Docker Compose（推荐）

```bash
docker compose up --build
# 打开 http://localhost:8000/docs
```

端口：

| 端口 | 协议 | 用途 |
|---|---|---|
| 8000 | TCP | HTTP API 与 `/docs` |
| 9999 | UDP | 本地回显端 |
| 9998 | UDP | 独立限速转发口（外部上报/批次注入入口） |

### 本地运行

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### 运行测试

```bash
pip install -r requirements-dev.txt
pytest tests/ -v
```

## 限速转发口（告警优先）

### 转发与排队规则

- **独立 IPv4 UDP 转发口**（默认 `0.0.0.0:9998`）接收原始 MTUP 报文，用
  **网关实收的 DSCP**（recvmsg 读取 IP TOS 辅助消息）识别告警，向本地回显端
  转发**原始报文并保留 DSCP**（逐包重写 IP_TOS）。
- **相邻发包至少间隔 200ms**；队列空闲后的首包立即发送，不额外等待。
- **有告警等候就先发告警，同类严格先到先发（FIFO）**。
- **最多积压 16 包**。队列满时：
  - 新**告警**可挤掉**最早到达的普通包**（被挤包记录 `evicted_by_alarm`），
    新告警顶到队尾，**收包次序不变**；
  - 队列里全是告警时新告警无处可挤，直接丢弃；
  - 任何新**普通包**直接丢弃（`queue_full_dropped`）。
- 转发时底层发送失败（如 EMSGSIZE）记录 `send_error`。

### 在 /docs 修改告警 DSCP

`PUT /forward/config`，体例如 `{"alarm_dscp": 46}`，取值 **0～63，默认 46（EF）**。

- 改动生效后，**所有尚未发出的包**立即按新规则重新分类，据此决定**谁被挤掉、
  谁先发**；队列内的**收包次序保持不变**（包上保存的是收包时的 DSCP，是否
  告警在选择/挤兑时按当前规则现算）。
- 每次有效修改 `epoch` 单调递增；取值相同不递增。
- **无效修改（越界、类型错误、多余字段）返回 422，原规则与队列保持不变。**

### 在 /docs 实际发批并追溯

1. `POST /forward/batch`：值班员实际发送一批**最多 32 个**带 DSCP 的 MTUP 报文。
   报文经真实 IPv4 UDP 发往本机转发口，与外部上报走完全相同的收包、分类、
   排队与转发路径；每个批次生成一个 UUID 批号（同时作为 MTUP 会话编号）。
   体例如：

   ```json
   {"packets": [{"dscp": 46, "size": 64}, {"dscp": 0, "size": 128}]}
   ```

2. `GET /forward/batch/{batch_id}`：凭批号查看
   - **回显端实收**的序号、DSCP 与**先后顺序**（`echo_received.arrivals`，
     含 `order/seq/dscp` 及回显端是否丢弃）；
   - **网关记录的逐包丢弃原因**（`packets[].drop_reason`）与最终状态
     （`forwarded`/`dropped`）、分类（`alarm`/`normal`）、收发 DSCP 与时间戳。
3. `GET /forward/queue`：查看当前队列快照（按收包次序）与累计丢弃统计。

丢弃原因取值：

| `drop_reason` | 含义 |
|---|---|
| `queue_full_dropped` | 队列满，新包被直接丢弃（满队普通包，或全告警时的新告警） |
| `evicted_by_alarm` | 该普通包在队列满时被新告警挤掉（最早到达的普通包） |
| `send_error: ...` | 向回显端转发时底层发送失败 |

## 值班流程：UDP 最大负载探测（/docs 内即可操作）

1. **设置回显端行为**：`PUT /echo/config`
   - `{"mode": "normal", "drop_threshold": 1000}` — UDP 负载超过 1000 字节即丢弃；
   - `{"mode": "disconnect", "drop_threshold": null}` — 断联，丢弃一切报文；
   - 入参校验失败返回 422，**原配置保持不变**。
2. **发起探测**：`POST /probe`（Body 可全部缺省）

   ```json
   {"min_size": 576, "max_size": 1400, "timeout_ms": 500, "small_size": 64}
   ```
3. **读取结论**：

   | `status` | 含义 | `max_confirmed_size` |
   |---|---|---|
   | `ok` | 已确认最大可用负载 | 确认值（等于 `max_size` 时 `reached_range_max=true`，实际上限可能更高） |
   | `below_range` | 链路正常，但范围下限都确认不了 | `null` |
   | `undetermined` | 大包失败后小包复核也失败，**链路不确定** | 此前已确认的下界（无则 `null`），**绝不把故障当作尺寸上限** |
   | `invalidated` | 探测期间回显端配置被修改，**本次结论作废** | `null` |

   `attempts[]` 列出每次探测（`probe`）与小包复核（`link-verify`）的尺寸、结果与 RTT。
4. 历史结论：`GET /probes`、`GET /probe/{probe_id}`（内存保留最近 200 条）。

> 原回显端与 `/probe` 行为在引入限速转发口后保持不变；回显端改用 `recvmsg`
> 接收以读取实收 DSCP，丢弃阈值/断联/epoch 语义完全一致。

## 判定规则与需求对应（探测）

- **禁止 IP 分片**：探测与回显 socket 均设置 `IP_MTU_DISCOVER/IP_PMTUDISC_DO`（DF=1），
  结果中 `df_enabled` 如实上报；超过路径 MTU 时发送直接失败（EMSGSIZE），按发送失败处理。
- **报文带本次探测编号**：每次运行生成 UUID，连同序号写入 28 字节报文头
  （`magic | UUID | seq | size | 填充`）；只有 magic/编号/序号/长度**全部对应**的回包才算成功。
- **大包失败小包复核**：大包超时或发送失败 → 立即用 `small_size`（默认 64B）复核链路；
  小包通 = 确为尺寸受限，继续二分；小包也不通 = `undetermined`，故障不记为尺寸上限。
- **配置改变结论作废**：回显端配置带单调递增的 `epoch`，探测开始/每步/结束比对，
  不一致即 `invalidated`。
- **并发与迟到回包隔离**：每次探测运行使用独立临时端口 socket 并 connect 到回显端，
  其他运行的回包在内核层就被过滤；迟到的本次回包按序号拒收并计入 `stray_replies`。
- **配置失败保留原状态**：配置先经 Pydantic 校验，通过才原子替换并递增 epoch。

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `ECHO_HOST` | `0.0.0.0` | 回显端监听地址 |
| `ECHO_PORT` | `9999` | 回显端 UDP 端口 |
| `PROBE_TARGET_HOST` | `127.0.0.1` | 探测默认目标（`POST /probe` 可用 `target_host/target_port` 覆盖） |
| `FORWARD_HOST` | `0.0.0.0` | 限速转发口监听地址 |
| `FORWARD_PORT` | `9998` | 限速转发口 UDP 端口（设为 `0` 则由内核分配，便于测试） |
| `FORWARD_TARGET_HOST` | `127.0.0.1` | 转发目标主机（本地回显端） |
| `FORWARD_TARGET_PORT` | `9999` | 转发目标端口 |
| `FORWARD_SEND_INTERVAL_MS` | `200` | 相邻发包最小间隔（毫秒），需求固定 200；调小仅用于测试加速 |

## 项目结构

```
app/
  main.py        # FastAPI 路由与生命周期（探测 + 回显配置 + 转发口）
  echo_server.py # 本地回显端（recvmsg 收 DSCP、阈值丢弃/断联、epoch、会话实收记录）
  forwarder.py   # 限速转发引擎（DSCP 识别、16 包队列、告警优先/FIFO、挤兑、批次追溯）
  prober.py      # 二分探测引擎（DF、探测编号、小包复核、作废判定）
  packets.py     # MTUP 探测报文编解码
  netutil.py     # DF 位与 DSCP/TOS（recvmsg 解析、逐包打标）
tests/test_api.py       # 探测与回显端测试
tests/test_forward.py   # 限速转发口端到端测试
Dockerfile / docker-compose.yml
```
