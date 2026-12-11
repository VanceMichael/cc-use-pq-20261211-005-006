# 果线分选带核验

包装站接收分选机的离线字节带，以站点和批次作为归属。来件可能乱序、混用两代格式或包含损坏记录。服务保留原字节和证据坐标，查询批次缺口，按封签和分选计划核对已收内容，并为包装线生成按序的单版本分选带。用站点工具可以制作新批次的分选带，或离线核验已收到的完整分选带。

## 运行

运行环境是 Linux、Node.js 22.12 至 22.x、npm 和锁定的 TypeScript 5.8.3。开发依赖由 package-lock.json 固定。编译后服务只使用 Node.js 内置模块。

```sh
npm run build
npm test
npm run acceptance
npm run split-acceptance
ORCHARD_DATA_DIR=./orchard-data PORT=8080 npm start
```

服务监听 IPv4 回环地址。工作库目录需允许创建普通文件、硬链接及同步目录项。用专用本地文件系统目录保存收件，使用者应限制该目录的写权限。损坏收件会阻止进程重新打开工作库，操作中的外部改写也可能使取证失败。应先停止服务，再从可信备份恢复整个工作库。临时文件名以 `.pending-` 开头，停机后可清理。当前库的保留策略是长期保留至容量上限，满库后可以查询或重试已收件，新的工作班次使用单独库。

## 站点工具

```sh
npm run station -- pack manifest.json lot.tape 2
npm run station -- verify lot.tape
curl -sS -H 'Content-Type: application/octet-stream' --data-binary @lot.tape http://127.0.0.1:8080/receipts
curl -sS http://127.0.0.1:8080/lots/LINE-02/CITRUS-06
```

分选清单如下。数组次序决定测量序号。重量单位为毫克，糖度单位为千分之一度 Brix，色级为 0 至 4。数值阈值与数据是合成分选场景的约定。

```json
{
  "station": "LINE-02",
  "lot": "CITRUS-06",
  "plan": "fresh",
  "samples": [
    {"massMg": 90000, "sugarMilli": 12000, "color": 3},
    {"massMg": 65000, "sugarMilli": 10000, "color": 2}
  ]
}
```

`pack` 拒绝覆盖已有文件，旧版遇到不能精确表达的记录会拒绝生成。 `verify` 接受单站单批、单一版本且从开批至封签依次排列的完整分选带。它报告版本、物理摘要、封签摘要和分级统计，错误给出第一处可判定问题的字节坐标。

## 分装给收货方（split/1）

已核验源批可以按订单反复分装给多个收货方。每张分装带只含本收货方被分配的槽位（允许不连续），并内嵌同一份**源批分装证明**：包装站 Ed25519 签名的承诺，绑定源身份、源计划/槽数、原批封签摘要和覆盖全部源槽的 Merkle 根；每个交付槽附带紧凑包含证据。收货方用预先可信的包装站公钥即可离线验明本件测量、本件封签、签名承诺以及对应的源批槽位，无需下载原批或获取其他收货方的测量。协议字节布局见 [WIRE.md](WIRE.md#分装带格式orchard-split1)。

```sh
# 1) 包装站生成签名密钥（状态目录持久化，公钥可经受控渠道预先分发给收货方）
npm run station -- keygen ./split-state

# 2) 用已核验原批带 + 装箱单办理一笔分装（同一 --state 内槽位独占、订单幂等）
#    上一节的 lot.tape 只有 2 个槽位，这里取 [1,2]；实际订单可任取去重的
#    非连续槽位（例如 2048 槽中取 16 个，见 tests/split-acceptance.ts）。
cat > order-a.json <<'JSON'
{
  "requestId": "ORDER-A-001",
  "recipient": "BUYER-ALPHA",
  "station": "LINE-02",
  "lot": "CITRUS-06",
  "slots": [1, 2],
  "tapeVersion": 2
}
JSON
npm run station -- split lot.tape order-a.json buyer-a.belt --state ./split-state

# 3) 收货方用预先可信公钥离线验带（也可用 --state ./split-state 自动找公钥）
npm run station -- split-verify buyer-a.belt --trust ./split-state/station-ed25519.pub

# 4) 回查源批：已分配 / 待确认预留 / 未分配 / 取证不足四段范围与对账
npm run station -- split-reconcile lot.tape --state ./split-state
```

`split` 的装箱单字段：`requestId`（幂等键，也接受 `orderId` 别名）、`recipient`（1–64 字符）、`station`、`lot`、`slots`（1–2048、去重、可非连续）、可选 `tapeVersion`（默认 2；选 1 时测量必须能精确表达，否则 422/字段错误）、可选 `createdAt`（缺省取首次建单时间并持久化）。成功输出包含 `orderId`、`slots`、`bytes`、`beltSha256`、`innerSealDigest`、`certificateKeyId`、`certificateRoot`、逐槽 `slotChecks`、源带坏帧数与 `sizeBudget`。`split` 与 `pack` 一样拒绝覆盖已存在的输出文件；确认丢失后用同一 `requestId` 重跑会返回台账中的同一订单与逐字节相同的带。

不变量由状态台账 `split-ledger.json` 与 `belts/<orderId>.belt` 持久保证：

- 只有槽位存在唯一一致测量（入库时核对过）才有配货资格；夹带坏帧的原带中坏帧只形成无效字节区间，不产生槽位。
- 订单创建即占位：`pending` 请求的槽位会挡住相交请求；确认时重新核对当前证据，槽位已冲突/缺失则订单置 `rejected`（`order-ineligible`），占位释放，绝不让当时待核的槽位流给新交付。
- 槽位一旦随 `confirmed` 订单交付，任何后续装箱单再次选用都返回 `slot-conflict`（详情含相交槽与持有订单）。
- 同一源批的证明在**首笔确认分装**时生成并冻结；之后即使源批新添冲突证据，已交付带文件仍是自包含原凭据，`split-verify` 照常通过；后续带也只从证明激活时冻结的全量快照出带，因此篡改/冲突测量无法通过 Merkle 承诺核对（`commitment-mismatch`），哪怕分装带自身封签被重算正确。
- 验带工具对截断（`split-truncated` 等）、CRC/尾部摘要错误、声明槽位与实带不符（`declaration-mismatch`）、内封签不符、证明签名不符一律以非零退出和结构化错误拒绝。
- 2,048 槽源批、每件 16 个非连续槽位时，整份分装带实测约 7.3 KiB，严格小于 24 KiB；生成文件、HTTP 下载字节与离线验带使用同一份字节。完整端到端情景（CLI + 服务 + 重启 + 全部对抗条件）由 `npm run split-acceptance` 执行。

## HTTP 接口

| 操作 | 输入与结果 |
| --- | --- |
| `POST /receipts` | 原始 `application/octet-stream`。返回 201 与收件，完全同字节重试返回 200 和原收件。 |
| `GET /receipts/{id}` | 读取收件编号、按出现顺序的帧结果、各状态计数及受影响批次。 |
| `GET /receipts/{id}/evidence?start=0&end=32` | 按起点含、终点不含的字节区间下载原样证据。每次最多 4,096 字节。 |
| `GET /lots?station=LINE-02&limit=20` | 站点可省略。按 ASCII 字典顺序分页，使用返回的 `next` 作为下一页的 `after`。 |
| `GET /lots/{station}/{lot}` | 读取开批计划对应的总槽位、缺失区间、冲突、异常槽位，以及经核验的摘要和分级统计。 |
| `GET /lots/{station}/{lot}/slots/{seq}?offset=0&limit=20` | 获取槽位的不同记录数、证据总数及逐页的版本、收件和字节坐标。 |
| `GET /lots/{station}/{lot}/tape?version=1` | 按指定版本出带。响应以 `X-Seal-Digest` 标明规范化摘要，以 `ETag` 标明当前字节摘要。 |
| `GET /splits/trust` | 返回包装站 Ed25519 信任锚 `{keyId, publicKeyPem}`，收货方经受控渠道预先留存该公钥。 |
| `POST /splits/orders` | JSON 装箱单（字段同 CLI 订单）。返回 201 与 `{replay, order}`；相同 `requestId` 同体重试返回 200 原订单；相交槽位 409 `slot-conflict`，槽位资格不足 409 `order-ineligible`。 |
| `GET /splits/orders?station=&lot=&status=&limit=` | 列出分装订单，可按站点/批次/状态（pending/confirmed/rejected）过滤；`limit` 1–100（默认 100），按创建时间倒序返回 `{items}`。 |
| `GET /splits/orders/{id}` | 读取订单状态、槽位、带摘要与证书键 ID。 |
| `POST /splits/orders/{id}/confirm` | 重新核对资格并确认；首笔确认激活源批证明、生成并持久化分装带。已确认订单重试返回同一结果（幂等）。 |
| `GET /splits/orders/{id}/belt` | 下载该订单的**整份分装带**（`application/octet-stream`），带 `ETag`（带 SHA-256）、`X-Split-Digest`、`X-Split-Order`、`X-Certificate-Key-Id`；未确认返回 409。 |
| `POST /splits/verify` | 以 `application/octet-stream` 上传分装带，用服务端包装站公钥执行与 `split-verify` 相同的验明；失败返回 422 与代码/坐标。 |
| `GET /splits/{station}/{lot}/reconcile` | 源批对账：`counts` 与 `ranges` 给出已分配、待确认预留、未分配、取证不足的连续区间，另含逐笔分配、待确认订单的失效槽、分配后出现冲突的槽与证明摘要。 |

HTTP 分页上限为 50。上传上限为 512 KiB，每笔最多 4,096 个有效或无效帧结果。空分隔符不计入结果，末尾未结束帧计入结果。超预算的上传整笔拒收。单库最多接受 64 笔不同收件及 8 MiB 原始数据。CRC 和封签用于核对完整性，接收来源由本地操作者管控。

同槽位的规范化记录一致时只计一次样本，每份上传证据仍可追溯。同槽位有不同记录时批次转为 `conflict`，包括此前已通过封签核验的批次。发现错误槽位或封签摘要不符时标为 `inconsistent`。缺开批记为 `awaiting-open`，有开批而有缺口记为 `incomplete`。这些状态下出带返回 409。可核验批次遇旧机精度不足时，旧版请求返回 422 及无法表示的槽位，新版仍可导出。工作库只追加收件，收件顺序与证据坐标重启后可复算。

字节协议见 [分选带格式](WIRE.md)。`wire/` 负责边界解码与编码，`grading/` 维护批次和分级，`depot/` 保管原始收件，`receiving/` 连接收件与出库，`service/` 提供 HTTP，`station/` 提供离线站点工具，`split/` 实现分装证明（Ed25519 信任锚与 Merkle 承诺）、分装带容器与离线验带、独占台账和源批对账。分装状态保存在工作库目录下的 `split-state/`（台账、`belts/` 带文件与 `station-ed25519.pem/.pub` 密钥）；该目录与收件库同生命周期，恢复工作库时应一并备份。
