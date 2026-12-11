import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { type TestContext } from 'node:test';
import { createTapeServer } from '../service/http.js';
import { Intake } from '../receiving/intake.js';
import { call, close, listen, upload } from './http-client.js';
import { tape } from './fixtures.js';
import { Lots, type Evidence } from '../grading/lots.js';
import { sealDigest } from '../grading/policy.js';
import type { LotIdentity, SampleRecord, TapeRecord } from '../wire/record.js';
import {
  generateStationKeys,
  loadPublicKeyPem,
  merkleProof,
  merkleRoot,
  signCertificate,
  slotLeaf,
  type CertificateClaims,
} from '../split/commitment.js';
import {
  buildSplitBelt,
  encodeContainer,
  parseContainer,
  verifySplitBelt,
  SPLIT_BELT_LIMIT,
  SplitBeltError,
  type SplitDeclaration,
} from '../split/belt.js';
import { SplitDomainError, SplitManager, type SourceReader, type SourceSnapshot } from '../split/store.js';
import { loadTapeSource } from '../split/source-tape.js';

const EV: Evidence = { receipt: 'test-receipt', start: 0, end: 1, version: 2 };

function makeLot(expected: number, station = 'LINE-02', lot = 'CITRUS-06') {
  const open = { station, lot, kind: 'open' as const, seq: 0 as const, plan: 'fresh' as const, expected };
  const samples: SampleRecord[] = [];
  for (let seq = 1; seq <= expected; seq++) {
    samples.push({
      station, lot, kind: 'sample', seq,
      massMg: 45_000 + ((seq * 7919) % 1_500_000),
      sugarMilli: 8_000 + ((seq * 104_729) % 32_000),
      color: seq % 5,
    });
  }
  const seal = {
    station, lot, kind: 'seal' as const, seq: expected + 1, count: expected,
    digest: sealDigest(open, samples),
  };
  return { open, samples, seal, records: [open, ...samples, seal] as TapeRecord[] };
}

/** 可在测试中追加冲突证据的源视图，等价于服务端 Lots 适配器。 */
class LotsSource implements SourceReader {
  readonly lots = new Lots();
  constructor(records: readonly TapeRecord[]) {
    for (const record of records) {
      this.lots.add(record, EV);
    }
  }
  snapshot(identity: LotIdentity): SourceSnapshot | undefined {
    const review = this.lots.review(identity);
    if (!review) {
      return undefined;
    }
    return { review, uniqueAt: seq => this.lots.uniqueSample(identity, seq) };
  }
  add(record: TapeRecord): void {
    this.lots.add(record, EV);
  }
}

async function tempDir(t: TestContext): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'orchard-split-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function domainError(promise: Promise<unknown>, code: string): Promise<SplitDomainError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof SplitDomainError, `期望 SplitDomainError ${code}，实际 ${String(error)}`);
    assert.equal(error.code, code);
    return error;
  }
  assert.fail(`期望请求被拒绝：${code}`);
}

function declarationFor(
  overrides: Partial<SplitDeclaration> & { slots: number[] },
): SplitDeclaration {
  return {
    format: 'orchard-split-decl/1',
    orderId: 'ORD-TEST00000000000001',
    requestId: 'REQ-TEST',
    recipient: 'BUYER-A',
    station: 'LINE-02',
    lot: 'CITRUS-06',
    plan: 'fresh',
    sourceExpected: 2048,
    tapeVersion: 2,
    createdAt: '2026-12-11T00:00:00.000Z',
    ...overrides,
  };
}

test('2048 槽源批取 16 个非连续槽位：整带不超过 24 KiB 且离线承诺全部可验', () => {
  const lot = makeLot(2048, 'A'.repeat(24), 'B'.repeat(24));
  const keys = generateStationKeys();
  const leaves = lot.samples.map(sample => slotLeaf(sample));
  const root = merkleRoot(leaves);
  const claims: CertificateClaims = {
    format: 'orchard-split-cert/1',
    keyId: keys.keyId,
    station: lot.open.station,
    lot: lot.open.lot,
    plan: 'fresh',
    expected: 2048,
    sourceSeal: lot.seal.digest,
    root: root.toString('hex'),
    firstOrderId: 'ORD-TEST00000000000001',
    createdAt: '2026-12-11T00:00:00.000Z',
  };
  const certificate = signCertificate(claims, keys.privateKey);
  const slots = [3, 17, 42, 100, 256, 512, 777, 1024, 1200, 1333, 1500, 1600, 1701, 1800, 1999, 2048];
  const selected = slots.map(seq => lot.samples[seq - 1]!);
  const proofs = slots.map(seq => merkleProof(leaves, seq));
  const declaration = declarationFor({
    station: lot.open.station, lot: lot.open.lot, slots, recipient: 'R'.repeat(48),
  });
  const belt = buildSplitBelt({ declaration, selected, certificate, proofs });

  assert.ok(belt.length <= SPLIT_BELT_LIMIT, `带长 ${belt.length} 超过 24 KiB`);
  assert.ok(belt.length < 12_000, `实际带长 ${belt.length} 余量异常`);
  const result = verifySplitBelt(belt, [keys.publicKey]);
  assert.equal(result.ok, true);
  assert.equal(result.attested, true);
  assert.equal(result.signatureValid, true);
  assert.equal(result.trustedKeyId, keys.keyId);
  assert.deepEqual(result.innerSlots, slots);
  assert.equal(result.innerSealValid, true);
  assert.equal(result.commitmentAllOk, true);
  assert.equal(result.slotChecks.length, 16);
  assert.ok(result.slotChecks.every(check => check.proofOk));
  assert.equal(result.withinBudget, true);

  // 没有预先可信公钥时仍可完成结构与承诺核对，但不声明受信。
  const unattested = verifySplitBelt(belt, []);
  assert.equal(unattested.ok, true);
  assert.equal(unattested.attested, false);
  assert.equal(unattested.signatureValid, null);
});

test('后续分装带篡改测量并重建内封签，仍被首笔证明的 Merkle 承诺拒绝', () => {
  const lot = makeLot(6);
  const keys = generateStationKeys();
  const leaves = lot.samples.map(sample => slotLeaf(sample));
  const cert = signCertificate({
    format: 'orchard-split-cert/1', keyId: keys.keyId, station: 'LINE-02', lot: 'CITRUS-06',
    plan: 'fresh', expected: 6, sourceSeal: lot.seal.digest, root: merkleRoot(leaves).toString('hex'),
    firstOrderId: 'ORD-A', createdAt: '2026-12-11T00:00:00.000Z',
  }, keys.privateKey);
  const slots = [1, 3];
  const original = slots.map(seq => lot.samples[seq - 1]!);
  const proofs = slots.map(seq => merkleProof(leaves, seq));
  const declaration = declarationFor({ sourceExpected: 6, slots });
  const good = buildSplitBelt({ declaration, selected: original, certificate: cert, proofs });
  assert.equal(verifySplitBelt(good, [keys.publicKey]).ok, true);

  // 攻击者改动槽 1 的重量，并让分装带自己的封签对篡改值保持正确。
  const tampered = original.map((sample, i) => i === 0 ? { ...sample, massMg: sample.massMg + 1 } : sample);
  const evilBelt = buildSplitBelt({ declaration, selected: tampered, certificate: cert, proofs });
  // 验带顺序先核内封签：若内封签有误应报 inner-seal-check；
  // 现在报 commitment-mismatch，恰好证明内封签对篡改值自洽而承诺不符。
  assert.throws(
    () => verifySplitBelt(evilBelt, [keys.publicKey]),
    (error: unknown) => error instanceof SplitBeltError && error.code === 'commitment-mismatch',
  );
  assert.throws(() => verifySplitBelt(evilBelt, []), { code: 'commitment-mismatch' });
});

test('截断、声明与实带不符、错误签名键都被验带拒绝并给出代码', () => {
  const lot = makeLot(4);
  const keys = generateStationKeys();
  const other = generateStationKeys();
  const leaves = lot.samples.map(sample => slotLeaf(sample));
  const cert = signCertificate({
    format: 'orchard-split-cert/1', keyId: keys.keyId, station: 'LINE-02', lot: 'CITRUS-06',
    plan: 'fresh', expected: 4, sourceSeal: lot.seal.digest, root: merkleRoot(leaves).toString('hex'),
    firstOrderId: 'ORD-A', createdAt: '2026-12-11T00:00:00.000Z',
  }, keys.privateKey);
  const slots = [2, 4];
  const selected = slots.map(seq => lot.samples[seq - 1]!);
  const proofs = slots.map(seq => merkleProof(leaves, seq));
  const declaration = declarationFor({ sourceExpected: 4, slots });
  const belt = buildSplitBelt({ declaration, selected, certificate: cert, proofs });

  assert.throws(() => verifySplitBelt(belt.subarray(0, belt.length - 13), [keys.publicKey]), SplitBeltError);
  assert.throws(() => verifySplitBelt(Buffer.concat([belt, Buffer.from([0])]), [keys.publicKey]), SplitBeltError);
  assert.throws(() => verifySplitBelt(belt, [other.publicKey]), { code: 'certificate-signature' });

  // 把声明里的首个槽位改成 3，实带仍是 [2,4]：声明与实带不符。
  const parsed = parseContainer(belt);
  const sections = new Map(parsed.sections.map(section => [section.tag, section.payload]));
  const badDeclaration = { ...declaration, slots: [3, 4] };
  const mismatched = encodeContainer([
    { tag: 1, payload: Buffer.from(JSON.stringify(badDeclaration), 'utf8') },
    { tag: 2, payload: sections.get(2)! },
    { tag: 3, payload: sections.get(3)! },
    { tag: 4, payload: sections.get(4)! },
    { tag: 5, payload: sections.get(5)! },
  ]);
  assert.throws(() => verifySplitBelt(mismatched, [keys.publicKey]), { code: 'declaration-mismatch' });

  // 容器外壳损坏（翻转魔数字节）。
  const broken = Buffer.from(belt);
  broken[0] = broken[0]! ^ 0xff;
  assert.throws(() => verifySplitBelt(broken), SplitBeltError);
});

test('台账：相交请求互斥、requestId 幂等、确认重试返回同一凭据', async t => {
  const dir = await tempDir(t);
  const lot = makeLot(6);
  const source = new LotsSource(lot.records);
  const manager = await SplitManager.open(dir, source);

  const a = await manager.createOrder({
    requestId: 'REQ-A', recipient: 'BUYER-A', station: 'LINE-02', lot: 'CITRUS-06', slots: [1, 3],
  });
  assert.equal(a.replay, false);
  assert.equal(a.order.status, 'pending');
  const b = await manager.createOrder({
    requestId: 'REQ-B', recipient: 'BUYER-B', station: 'LINE-02', lot: 'CITRUS-06', slots: [2],
  });
  assert.equal(b.order.id !== a.order.id, true);

  // 未确认请求也占位：相交的新请求被拒。
  const pendingOverlap = await domainError(
    manager.createOrder({ requestId: 'REQ-P', recipient: 'BUYER-P', station: 'LINE-02', lot: 'CITRUS-06', slots: [3] }),
    'slot-conflict',
  );
  assert.deepEqual((pendingOverlap.details?.overlaps as { seq: number }[]).map(o => o.seq), [3]);

  // 同一 requestId 同体重试返回同一订单；异体冲突。
  const aRetry = await manager.createOrder({
    requestId: 'REQ-A', recipient: 'BUYER-A', station: 'LINE-02', lot: 'CITRUS-06', slots: [1, 3],
  });
  assert.equal(aRetry.replay, true);
  assert.equal(aRetry.order.id, a.order.id);
  await assert.rejects(
    manager.createOrder({ requestId: 'REQ-A', recipient: 'BUYER-A', station: 'LINE-02', lot: 'CITRUS-06', slots: [1] }),
    { code: 'request-id-conflict' },
  );

  const confirmedA = await manager.confirmOrder(a.order.id);
  assert.equal(confirmedA.order.status, 'confirmed');
  assert.ok(confirmedA.belt.length > 0);
  const retryA = await manager.confirmOrder(a.order.id);
  assert.deepEqual(retryA.belt, confirmedA.belt, '确认丢失重试必须返回同一份带字节');
  assert.equal(retryA.order.beltSha256, confirmedA.order.beltSha256);

  await manager.confirmOrder(b.order.id);
  // 已分配槽位不能再进任何装箱单。
  await assert.rejects(
    manager.createOrder({ requestId: 'REQ-D', recipient: 'BUYER-D', station: 'LINE-02', lot: 'CITRUS-06', slots: [1] }),
    { code: 'slot-conflict' },
  );

  const trust = await manager.trustInfo();
  const verification = verifySplitBelt(confirmedA.belt, [loadPublicKeyPem(trust.publicKeyPem)]);
  assert.equal(verification.attested, true);
  assert.deepEqual(verification.innerSlots, [1, 3]);
});

test('并发相交请求只有一笔成功；同一 requestId 并发重试只产生一个订单', async t => {
  const dir = await tempDir(t);
  const source = new LotsSource(makeLot(10).records);
  const manager = await SplitManager.open(dir, source);

  const overlapping = await Promise.allSettled([
    manager.createOrder({ requestId: 'CONC-1', recipient: 'A', station: 'LINE-02', lot: 'CITRUS-06', slots: [1, 2] }),
    manager.createOrder({ requestId: 'CONC-2', recipient: 'B', station: 'LINE-02', lot: 'CITRUS-06', slots: [2, 3] }),
  ]);
  const fulfilled = overlapping.filter(result => result.status === 'fulfilled');
  const rejected = overlapping.filter(result => result.status === 'rejected');
  assert.equal(fulfilled.length, 1);
  assert.equal(rejected.length, 1);
  assert.ok(rejected[0]?.reason instanceof SplitDomainError && rejected[0].reason.code === 'slot-conflict');

  const sameKey = await Promise.all([
    manager.createOrder({ requestId: 'CONC-SAME', recipient: 'C', station: 'LINE-02', lot: 'CITRUS-06', slots: [4] }),
    manager.createOrder({ requestId: 'CONC-SAME', recipient: 'C', station: 'LINE-02', lot: 'CITRUS-06', slots: [4] }),
  ]);
  assert.equal(sameKey[0]!.order.id, sameKey[1]!.order.id);
  assert.equal(sameKey.filter(result => result.replay).length, 1);
  assert.equal(sameKey.filter(result => !result.replay).length, 1);
});

test('首笔分装后出现冲突证据：已确认带仍按原凭据验证，未确认请求重核资格并失败', async t => {
  const dir = await tempDir(t);
  const lot = makeLot(6);
  const source = new LotsSource(lot.records);
  const manager = await SplitManager.open(dir, source);

  const a = await manager.createOrder({
    requestId: 'REQ-A', recipient: 'BUYER-A', station: 'LINE-02', lot: 'CITRUS-06', slots: [1, 2],
  });
  const { belt: beltA } = await manager.confirmOrder(a.order.id);
  const trustBefore = await manager.trustInfo();

  // 首笔之后为槽 3 添入冲突测量。
  source.add({ ...lot.samples[2]!, sugarMilli: 10_500 });
  const review = source.snapshot({ station: 'LINE-02', lot: 'CITRUS-06' })!.review;
  assert.equal(review.view.status, 'conflict');
  assert.deepEqual(review.view.conflicts, [3]);

  // 已确认的 A 件不依赖当前批次状态，原凭据依然验明。
  const stillOk = verifySplitBelt(beltA, [loadPublicKeyPem(trustBefore.publicKeyPem)]);
  assert.equal(stillOk.ok, true);
  assert.equal(stillOk.attested, true);
  assert.deepEqual(stillOk.innerSlots, [1, 2]);

  // 新的未确认请求先占位槽 4、5。
  const p = await manager.createOrder({
    requestId: 'REQ-P', recipient: 'BUYER-P', station: 'LINE-02', lot: 'CITRUS-06', slots: [4, 5],
  });
  await assert.rejects(
    manager.createOrder({ requestId: 'REQ-Q', recipient: 'BUYER-Q', station: 'LINE-02', lot: 'CITRUS-06', slots: [4] }),
    { code: 'slot-conflict' },
  );
  // 槽 4 随后收到冲突证据；确认时必须重新核对并拒绝，不能把待核槽留给新交付。
  source.add({ ...lot.samples[3]!, massMg: 99_999 });
  const failure = await domainError(manager.confirmOrder(p.order.id), 'order-ineligible');
  assert.deepEqual((failure.details?.slots as { seq: number }[]).map(s => s.seq), [4]);
  const rejected = await manager.getOrder(p.order.id);
  assert.equal(rejected.status, 'rejected');
  // 拒绝后槽 4 已是取证不足，新请求同样不能交付。
  await assert.rejects(
    manager.createOrder({ requestId: 'REQ-R', recipient: 'BUYER-R', station: 'LINE-02', lot: 'CITRUS-06', slots: [4] }),
    { code: 'order-ineligible' },
  );

  const report = await manager.reconcile({ station: 'LINE-02', lot: 'CITRUS-06' });
  assert.equal(report.counts.allocated, 2);
  assert.equal(report.counts.insufficient, 2); // 槽 3、4
  assert.equal(report.counts.unallocated, 2); // 槽 5、6
  assert.deepEqual(report.ranges.allocated, [{ first: 1, last: 2 }]);
  assert.deepEqual(report.ranges.insufficient, [{ first: 3, last: 4 }]);
  assert.deepEqual(report.ranges.unallocated, [{ first: 5, last: 6 }]);
  assert.deepEqual(report.allocatedChanged, []);
  assert.equal(report.certificate?.root, stillOk.certificate.root);
  assert.equal(report.pending.length, 0);

  // 重启台账：订单、带字节、证明锚点全部持久化且一致。
  const reopened = await SplitManager.open(dir, source);
  const again = await reopened.getOrder(a.order.id);
  assert.equal(again.status, 'confirmed');
  const restored = await reopened.getBelt(a.order.id);
  assert.deepEqual(restored.belt, beltA);
  const trustAfter = await reopened.trustInfo();
  assert.equal(trustAfter.keyId, trustBefore.keyId);
});

test('夹带坏帧的原带只让核对一致的测量具备配货资格', async t => {
  const dir = await tempDir(t);
  const lot = makeLot(3);
  // 在完整好带之后夹带一个独立的非法转义坏帧（与好帧以分隔符隔开）。
  const good = tape(lot.records, 2);
  const withBad = Buffer.concat([good, Buffer.from([255, 7, 0])]);
  const loaded = loadTapeSource(withBad);
  assert.equal(loaded.invalidFrames.length, 1);
  assert.equal(loaded.invalidFrames[0]?.code, 'escape');
  assert.equal(loaded.frameCount, lot.records.length);
  const manager = await SplitManager.open(dir, loaded.source);
  const order = await manager.createOrder({
    requestId: 'REQ-OK', recipient: 'BUYER-A', station: 'LINE-02', lot: 'CITRUS-06', slots: [1, 3],
  });
  const { belt } = await manager.confirmOrder(order.order.id);
  assert.equal(belt.length > 0, true);

  // 缺槽批次中的槽位无配货资格。
  const incomplete = makeLot(4);
  const missingTape = tape([incomplete.open, incomplete.samples[0]!, incomplete.seal], 2);
  const missingSource = loadTapeSource(missingTape);
  const manager2 = await SplitManager.open(await tempDir(t), missingSource.source);
  await assert.rejects(
    manager2.createOrder({ requestId: 'REQ-BAD', recipient: 'B', station: 'LINE-02', lot: 'CITRUS-06', slots: [2] }),
    { code: 'order-ineligible' },
  );
});

test('HTTP 分装流程：下单/确认/传输同一份带、离线验明、相交 409、重启对账', async t => {
  const dir = await tempDir(t);
  const server = createTapeServer(await Intake.open(dir), error => t.diagnostic(String(error)));
  const port = await listen(server);
  t.after(async () => { await close(server); });

  const lot = makeLot(6);
  const uploaded = await upload(port, tape(lot.records, 2));
  assert.equal(uploaded.status, 201);

  const trust = await call(port, '/splits/trust');
  assert.equal(trust.status, 200);
  const trustJson = trust.json<{ keyId: string; publicKeyPem: string }>();
  const publicKey = loadPublicKeyPem(trustJson.publicKeyPem);

  const createA = await call(port, '/splits/orders', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    chunks: [Buffer.from(JSON.stringify({
      requestId: 'http-a', recipient: 'HTTP-BUYER-A', station: 'LINE-02', lot: 'CITRUS-06', slots: [1, 2],
    }))],
  });
  assert.equal(createA.status, 201);
  const orderA = createA.json<{ order: { id: string; status: string } }>().order;
  assert.equal(orderA.status, 'pending');
  const orderGet = await call(port, `/splits/orders/${orderA.id}`);
  assert.equal(orderGet.status, 200);
  assert.equal(orderGet.json<{ id: string; status: string }>().id, orderA.id);
  assert.equal(orderGet.json<{ status: string }>().status, 'pending');

  const replayCreate = await call(port, '/splits/orders', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    chunks: [Buffer.from(JSON.stringify({
      requestId: 'http-a', recipient: 'HTTP-BUYER-A', station: 'LINE-02', lot: 'CITRUS-06', slots: [1, 2],
    }))],
  });
  assert.equal(replayCreate.status, 200);
  assert.equal(replayCreate.json<{ replay: boolean; order: { id: string } }>().order.id, orderA.id);

  const beforeConfirm = await call(port, `/splits/orders/${orderA.id}/belt`);
  assert.equal(beforeConfirm.status, 409);

  const confirmA = await call(port, `/splits/orders/${orderA.id}/confirm`, { method: 'POST' });
  assert.equal(confirmA.status, 200);
  const confirmBody = confirmA.json<{ beltSha256: string; beltBytes: number }>();
  assert.ok(confirmBody.beltBytes > 0);

  const beltResponse = await call(port, `/splits/orders/${orderA.id}/belt`);
  assert.equal(beltResponse.status, 200);
  assert.equal(beltResponse.headers['x-split-digest'], confirmBody.beltSha256);
  assert.equal(beltResponse.headers.etag, `"${confirmBody.beltSha256}"`);
  assert.equal(beltResponse.headers['content-length'], String(beltResponse.body.length));
  assert.equal(beltResponse.body.length, confirmBody.beltBytes);
  const verified = verifySplitBelt(beltResponse.body, [publicKey]);
  assert.equal(verified.attested, true);
  assert.deepEqual(verified.innerSlots, [1, 2]);
  assert.ok(beltResponse.body.length <= SPLIT_BELT_LIMIT);

  // 确认重试返回同一字节。
  const confirmRetry = await call(port, `/splits/orders/${orderA.id}/confirm`, { method: 'POST' });
  const beltRetry = await call(port, `/splits/orders/${orderA.id}/belt`);
  assert.deepEqual(beltRetry.body, beltResponse.body);
  assert.equal(confirmRetry.status, 200);

  // B 领不相交槽位；相交请求被拒。
  const createB = await call(port, '/splits/orders', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    chunks: [Buffer.from(JSON.stringify({
      requestId: 'http-b', recipient: 'HTTP-BUYER-B', station: 'LINE-02', lot: 'CITRUS-06', slots: [4, 5],
    }))],
  });
  assert.equal(createB.status, 201);
  await call(port, `/splits/orders/${createB.json<{ order: { id: string } }>().order.id}/confirm`, { method: 'POST' });

  const overlap = await call(port, '/splits/orders', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    chunks: [Buffer.from(JSON.stringify({
      requestId: 'http-c', recipient: 'HTTP-BUYER-C', station: 'LINE-02', lot: 'CITRUS-06', slots: [2, 6],
    }))],
  });
  assert.equal(overlap.status, 409);
  assert.equal(overlap.json<{ error: string }>().error, 'slot-conflict');

  // 服务端验带接口：好带通过，篡改带 422。
  const verifyGood = await call(port, '/splits/verify', {
    method: 'POST', headers: { 'content-type': 'application/octet-stream' }, chunks: [beltResponse.body],
  });
  assert.equal(verifyGood.status, 200);
  assert.equal(verifyGood.json<{ attested: boolean }>().attested, true);

  const tampered = Buffer.from(beltResponse.body);
  tampered.writeUInt8(tampered.readUInt8(tampered.length - 40) ^ 0x01, tampered.length - 40);
  const verifyBad = await call(port, '/splits/verify', {
    method: 'POST', headers: { 'content-type': 'application/octet-stream' }, chunks: [tampered],
  });
  assert.equal(verifyBad.status, 422);

  // 新冲突证据后对账三分段。
  const conflictUpload = await upload(port, tape([{ ...lot.samples[2]!, sugarMilli: 10_500 }], 2));
  assert.equal(conflictUpload.status, 201);
  const reconcile = await call(port, '/splits/LINE-02/CITRUS-06/reconcile');
  assert.equal(reconcile.status, 200);
  const report = reconcile.json<{
    counts: { allocated: number; reserved: number; unallocated: number; insufficient: number };
    ranges: { allocated: unknown[]; insufficient: unknown[]; unallocated: unknown[] };
  }>();
  assert.deepEqual(report.counts, { allocated: 4, reserved: 0, unallocated: 1, insufficient: 1 });
  assert.deepEqual(report.ranges.allocated, [{ first: 1, last: 2 }, { first: 4, last: 5 }]);
  assert.deepEqual(report.ranges.insufficient, [{ first: 3, last: 3 }]);
  assert.deepEqual(report.ranges.unallocated, [{ first: 6, last: 6 }]);

  // 带列表过滤。
  const list = await call(port, '/splits/orders?station=LINE-02&lot=CITRUS-06&status=confirmed');
  assert.equal(list.status, 200);
  assert.equal(list.json<{ items: unknown[] }>().items.length, 2);
});
