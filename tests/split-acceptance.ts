import assert from 'node:assert/strict';
import { execFile, spawn, type ChildProcessWithoutNullStreams, type ExecFileException } from 'node:child_process';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { promisify } from 'node:util';
import { call, upload } from './http-client.js';
import { encodeFrame, TapeDecoder, type FrameOutcome } from '../wire/framing.js';
import { sealDigest } from '../grading/policy.js';
import type { SampleRecord } from '../wire/record.js';
import { encodeContainer, parseContainer, readDeclaration, SPLIT_BELT_LIMIT } from '../split/belt.js';

const run = promisify(execFile);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const STATION = join(ROOT, 'dist', 'station', 'main.js');
const SERVER = join(ROOT, 'dist', 'service', 'main.js');

const STATION_ID = 'PACK-07';
const LOT_ID = 'ORCHARD-2048';
const SOURCE_SLOTS = 2048;
const A_SLOTS = [2, 19, 37, 64, 128, 200, 300, 488, 700, 900, 1100, 1300, 1500, 1700, 1900, 2048];
const B_SLOTS = [1, 10, 25, 50, 99, 150, 250, 400, 600, 800, 1000, 1200, 1400, 1600, 1800, 2000];

function stage(value: unknown): void {
  console.log(JSON.stringify(value));
}

function sha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

async function cli(args: string[], cwd = ROOT): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const result = await run(process.execPath, [STATION, ...args], { cwd, timeout: 30_000, maxBuffer: 8 * 1024 * 1024 });
    return { code: 0, stdout: result.stdout.toString(), stderr: result.stderr.toString() };
  } catch (error) {
    const e = error as ExecFileException & { stdout?: Buffer | string; stderr?: Buffer | string };
    return {
      code: typeof e.code === 'number' ? e.code : 1,
      stdout: e.stdout ? e.stdout.toString() : '',
      stderr: e.stderr ? e.stderr.toString() : String(error),
    };
  }
}

function parseCliJson(output: string): Record<string, unknown> {
  return JSON.parse(output.trim()) as Record<string, unknown>;
}

async function startServer(directory: string): Promise<{ child: ChildProcessWithoutNullStreams; port: number }> {
  const child = spawn(process.execPath, [SERVER], {
    env: { ...process.env, PORT: '0', ORCHARD_DATA_DIR: directory },
  });
  const lines = createInterface({ input: child.stdout });
  const timer = setTimeout(() => child.kill('SIGKILL'), 10_000);
  child.stderr.pipe(process.stderr);
  try {
    const result = await lines[Symbol.asyncIterator]().next();
    const match = result.done ? null : /127\.0\.0\.1:([0-9]+)$/.exec(result.value);
    if (!match) {
      throw new Error('分装验收：服务未能监听');
    }
    return { child, port: Number(match[1]) };
  } finally {
    clearTimeout(timer);
    lines.close();
  }
}

async function stopServer(child: ChildProcessWithoutNullStreams): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return;
  }
  const exited = once(child, 'exit');
  const timer = setTimeout(() => child.kill('SIGKILL'), 10_000);
  child.kill('SIGTERM');
  try {
    const [code] = await exited;
    assert.equal(code, 0, '服务退出码应为 0');
  } finally {
    clearTimeout(timer);
  }
}

function expandRanges(ranges: { first: number; last: number }[]): number[] {
  const out: number[] = [];
  for (const range of ranges) {
    for (let seq = range.first; seq <= range.last; seq++) {
      out.push(seq);
    }
  }
  return out.sort((a, b) => a - b);
}

/** 改写分装带 TAPE 段中的首个测量并重算内封签，其余段（含承诺证明与 Merkle 证据）原样保留。 */
function tamperInnerTape(beltBytes: Buffer, mutate: (sample: SampleRecord) => SampleRecord): Buffer {
  const parsed = parseContainer(beltBytes);
  const tapeSection = parsed.sections.find(section => section.tag === 2);
  const declarationSection = parsed.sections.find(section => section.tag === 1);
  assert.ok(tapeSection && declarationSection);
  const declaration = readDeclaration(declarationSection.payload);
  const scanner = new TapeDecoder();
  const outcomes: FrameOutcome[] = [...scanner.write(tapeSection.payload)];
  const tail = scanner.finish();
  assert.equal(tail, undefined);
  const valid = outcomes.filter((frame): frame is Extract<FrameOutcome, { status: 'valid' }> => frame.status === 'valid');
  const samples = valid.slice(1, -1).map(frame => frame.record).map((record, index) => {
    assert.equal(record.kind, 'sample');
    return index === 0 ? mutate(record) : record;
  }) as SampleRecord[];
  const deliveryOpen = {
    station: declaration.station, lot: declaration.lot, kind: 'open' as const, seq: 0 as const,
    plan: declaration.plan, expected: declaration.slots.length,
  };
  const digest = sealDigest(deliveryOpen, samples);
  const seal = {
    station: declaration.station, lot: declaration.lot, kind: 'seal' as const,
    seq: declaration.slots.length + 1, count: declaration.slots.length, digest,
  };
  const tape = Buffer.concat([deliveryOpen, ...samples, seal].map(record => encodeFrame(record, declaration.tapeVersion)));
  return encodeContainer(parsed.sections.map(section =>
    section.tag === 2 ? { tag: 2, payload: tape } : { tag: section.tag, payload: section.payload }));
}

async function main(): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), 'orchard-split-accept-'));
  const cliState = join(dir, 'cli-state');
  const serverData = join(dir, 'server-data');
  let server: ChildProcessWithoutNullStreams | undefined;
  try {
    // 1) 构造 2048 槽已核验源批，并以既有站点工具出原批带。
    const samples: SampleRecord[] = [];
    const manifestSamples: { massMg: number; sugarMilli: number; color: number }[] = [];
    for (let seq = 1; seq <= SOURCE_SLOTS; seq++) {
      const sample: SampleRecord = {
        station: STATION_ID, lot: LOT_ID, kind: 'sample', seq,
        massMg: 45_000 + ((seq * 7919) % 1_500_000),
        sugarMilli: 8_000 + ((seq * 104_729) % 32_000),
        color: seq % 5,
      };
      samples.push(sample);
      manifestSamples.push({ massMg: sample.massMg, sugarMilli: sample.sugarMilli, color: sample.color });
    }
    const manifestPath = join(dir, 'big-manifest.json');
    const sourcePath = join(dir, 'source-2048.tape');
    await writeFile(manifestPath, JSON.stringify({
      station: STATION_ID, lot: LOT_ID, plan: 'fresh', samples: manifestSamples,
    }));
    const pack = await cli(['pack', manifestPath, sourcePath, '2']);
    assert.equal(pack.code, 0, pack.stderr);
    const packInfo = parseCliJson(pack.stdout) as { bytes: number; sealDigest: string };
    assert.ok(packInfo.bytes < 512 * 1024);
    const sourceBytes = await readFile(sourcePath);
    const sourceVerify = await cli(['verify', sourcePath]);
    assert.equal(sourceVerify.code, 0, sourceVerify.stderr);
    const sourceResult = parseCliJson(sourceVerify.stdout) as { lot: { status: string; expected: number; digest: string } };
    assert.equal(sourceResult.lot.status, 'verified');
    assert.equal(sourceResult.lot.expected, 2048);
    assert.equal(sourceResult.lot.digest, packInfo.sealDigest);
    stage({ 阶段: '2048 槽源批与原批封签', sourceBytes: sourceBytes.length, sealDigest: packInfo.sealDigest });

    // 2) 包装站生成受信密钥，并为两个收货方分别办理 16 个非连续槽位的分装。
    const keygen = await cli(['keygen', cliState]);
    assert.equal(keygen.code, 0, keygen.stderr);
    const trustPub = join(cliState, 'station-ed25519.pub');
    await writeFile(join(dir, 'order-a.json'), JSON.stringify({
      requestId: 'ACC-A', recipient: 'RECIPIENT-ALPHA', station: STATION_ID, lot: LOT_ID, slots: A_SLOTS,
    }));
    await writeFile(join(dir, 'order-b.json'), JSON.stringify({
      requestId: 'ACC-B', recipient: 'RECIPIENT-BETA', station: STATION_ID, lot: LOT_ID, slots: B_SLOTS,
    }));
    const beltAPath = join(dir, 'beltA.belt');
    const beltBPath = join(dir, 'beltB.belt');
    const splitA = await cli(['split', sourcePath, join(dir, 'order-a.json'), beltAPath, '--state', cliState]);
    assert.equal(splitA.code, 0, splitA.stderr);
    const infoA = parseCliJson(splitA.stdout) as {
      bytes: number; beltSha256: string; attested: boolean; slots: number[];
      slotChecks: { seq: number; proofOk: boolean }[]; certificateRoot: string; replay: boolean;
    };
    assert.deepEqual(infoA.slots, A_SLOTS);
    assert.equal(infoA.attested, true);
    assert.ok(infoA.slotChecks.every(check => check.proofOk));
    assert.ok(infoA.bytes <= SPLIT_BELT_LIMIT, `A 带 ${infoA.bytes} 超过 24 KiB`);
    assert.equal(infoA.bytes, (await readFile(beltAPath)).length);

    const splitB = await cli(['split', sourcePath, join(dir, 'order-b.json'), beltBPath, '--state', cliState]);
    assert.equal(splitB.code, 0, splitB.stderr);
    const infoB = parseCliJson(splitB.stdout) as { bytes: number; slots: number[]; certificateRoot: string };
    assert.deepEqual(infoB.slots, B_SLOTS);
    assert.ok(infoB.bytes <= SPLIT_BELT_LIMIT);
    assert.equal(infoB.certificateRoot, infoA.certificateRoot, '同一源批首笔证明必须稳定复用');

    // 收货方只用带文件与预先可信公钥离线验明（不接触源批/另一方测量）。
    const verifyA = await cli(['split-verify', beltAPath, '--trust', trustPub]);
    assert.equal(verifyA.code, 0, verifyA.stderr);
    const verA = parseCliJson(verifyA.stdout) as {
      ok: boolean; attested: boolean; bytes: number; innerSlots: number[]; withinBudget: boolean;
      certificate: { root: string };
    };
    assert.equal(verA.ok, true);
    assert.equal(verA.attested, true);
    assert.deepEqual(verA.innerSlots, A_SLOTS);
    assert.equal(verA.bytes, infoA.bytes);
    assert.equal(verA.withinBudget, true);
    const verifyB = await cli(['split-verify', beltBPath, '--trust', trustPub]);
    assert.equal(verifyB.code, 0, verifyB.stderr);
    assert.equal(parseCliJson(verifyB.stdout).attested, true);
    stage({
      阶段: 'CLI 两方分装与离线验明',
      A: { bytes: infoA.bytes, limit: SPLIT_BELT_LIMIT, budgetKiB: (SPLIT_BELT_LIMIT / 1024) },
      B: { bytes: infoB.bytes },
      root: infoA.certificateRoot,
    });

    // 3) 相交请求被拒；第一方确认丢失后用同一 requestId 重试，得到逐字节相同的凭据。
    await writeFile(join(dir, 'order-c.json'), JSON.stringify({
      requestId: 'ACC-C', recipient: 'RECIPIENT-GAMMA', station: STATION_ID, lot: LOT_ID,
      slots: [A_SLOTS[5]!, 999],
    }));
    const overlap = await cli(['split', sourcePath, join(dir, 'order-c.json'), join(dir, 'beltC.belt'), '--state', cliState]);
    assert.notEqual(overlap.code, 0);
    const overlapError = JSON.parse(overlap.stderr.trim()) as { error: string; details: { overlaps: unknown[] } };
    assert.equal(overlapError.error, 'slot-conflict');
    assert.equal(overlapError.details.overlaps.length, 1);

    const retryPath = join(dir, 'beltA-retry.belt');
    const retry = await cli(['split', sourcePath, join(dir, 'order-a.json'), retryPath, '--state', cliState]);
    assert.equal(retry.code, 0, retry.stderr);
    const retryInfo = parseCliJson(retry.stdout) as { replay: boolean; beltSha256: string };
    assert.equal(retryInfo.replay, true);
    assert.equal(sha256(await readFile(beltAPath)), retryInfo.beltSha256);
    assert.equal(sha256(await readFile(retryPath)), sha256(await readFile(beltAPath)));
    stage({ 阶段: '相交互斥与丢失重试幂等', overlap: overlapError.error, retryIdentical: true });

    // 4) 对抗验带：后续带测量与首笔承诺不符（即使内封签正确）、声明不符、截断均拒绝。
    const tamperedPath = join(dir, 'beltB-tampered.belt');
    const tampered = tamperInnerTape(await readFile(beltBPath), sample => ({ ...sample, massMg: sample.massMg + 1 }));
    await writeFile(tamperedPath, tampered);
    const tamperVerify = await cli(['split-verify', tamperedPath, '--trust', trustPub]);
    assert.notEqual(tamperVerify.code, 0);
    const tamperError = JSON.parse(tamperVerify.stderr.trim()) as { error: string };
    assert.equal(tamperError.error, 'commitment-mismatch', tamperVerify.stderr);

    const mismatchDecl = Buffer.from(await readFile(beltAPath));
    const parsed = parseContainer(mismatchDecl);
    const sections = parsed.sections.map(section => ({ tag: section.tag, payload: section.payload }));
    const declSection = sections.find(section => section.tag === 1)!;
    const badDecl = JSON.parse(declSection.payload.toString('utf8')) as Record<string, unknown>;
    badDecl.slots = [A_SLOTS[0]! + 1, ...A_SLOTS.slice(1)];
    declSection.payload = Buffer.from(JSON.stringify(badDecl), 'utf8');
    const mismatchPath = join(dir, 'beltA-decl-mismatch.belt');
    await writeFile(mismatchPath, encodeContainer(sections));
    const declVerify = await cli(['split-verify', mismatchPath, '--trust', trustPub]);
    assert.notEqual(declVerify.code, 0);
    assert.equal(JSON.parse(declVerify.stderr.trim()).error, 'declaration-mismatch');

    const truncatedPath = join(dir, 'beltA-truncated.belt');
    await writeFile(truncatedPath, (await readFile(beltAPath)).subarray(0, 64));
    const truncVerify = await cli(['split-verify', truncatedPath, '--trust', trustPub]);
    assert.notEqual(truncVerify.code, 0);
    assert.match(JSON.parse(truncVerify.stderr.trim()).error, /^split-|section-|trailer/);
    stage({ 阶段: '工具拒绝篡改承诺/声明不符/截断', rejections: ['commitment-mismatch', 'declaration-mismatch', 'truncated'] });

    // 5) 起服务：上传夹带坏帧的 2048 原带，走 HTTP 下单/确认/传输，并用同一带离线验明。
    const started = await startServer(serverData);
    server = started.child;
    const port = started.port;
    const uploadClean = await upload(port, sourceBytes);
    assert.equal(uploadClean.status, 201);
    const uploadBad = await upload(port, Buffer.concat([sourceBytes, Buffer.from([255, 7, 0])]));
    assert.equal(uploadBad.status, 201);
    const badReceipt = uploadBad.json<{ receipt: { counts: { invalid: number } } }>();
    assert.ok(badReceipt.receipt.counts.invalid >= 1);
    const lotView = (await call(port, `/lots/${STATION_ID}/${LOT_ID}`)).json<{ status: string }>();
    assert.equal(lotView.status, 'verified');

    const trustResp = await call(port, '/splits/trust');
    assert.equal(trustResp.status, 200);
    const serverTrust = trustResp.json<{ keyId: string; publicKeyPem: string }>();
    await writeFile(join(dir, 'server-trust.pub'), serverTrust.publicKeyPem);

    const createHttpA = await call(port, '/splits/orders', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      chunks: [Buffer.from(JSON.stringify({
        requestId: 'HTTP-A', recipient: 'HTTP-ALPHA', station: STATION_ID, lot: LOT_ID, slots: A_SLOTS,
      }))],
    });
    assert.equal(createHttpA.status, 201);
    const httpOrderA = createHttpA.json<{ order: { id: string; status: string } }>().order;
    assert.equal(httpOrderA.status, 'pending');
    const confirmHttpA = await call(port, `/splits/orders/${httpOrderA.id}/confirm`, { method: 'POST' });
    assert.equal(confirmHttpA.status, 200);
    const confirmInfo = confirmHttpA.json<{ beltSha256: string; beltBytes: number }>();
    const httpBeltA = await call(port, `/splits/orders/${httpOrderA.id}/belt`);
    assert.equal(httpBeltA.status, 200);
    assert.equal(httpBeltA.body.length, confirmInfo.beltBytes);
    assert.equal(httpBeltA.headers['x-split-digest'], confirmInfo.beltSha256);
    assert.ok(httpBeltA.body.length <= SPLIT_BELT_LIMIT);
    await writeFile(join(dir, 'httpA.belt'), httpBeltA.body);
    const httpCliVerifyA = await cli(['split-verify', join(dir, 'httpA.belt'), '--trust', join(dir, 'server-trust.pub')]);
    assert.equal(httpCliVerifyA.code, 0, httpCliVerifyA.stderr);
    const httpVerA = parseCliJson(httpCliVerifyA.stdout) as { attested: boolean; bytes: number; innerSlots: number[] };
    assert.equal(httpVerA.attested, true);
    assert.deepEqual(httpVerA.innerSlots, A_SLOTS);
    assert.equal(httpVerA.bytes, httpBeltA.body.length);

    const createHttpB = await call(port, '/splits/orders', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      chunks: [Buffer.from(JSON.stringify({
        requestId: 'HTTP-B', recipient: 'HTTP-BETA', station: STATION_ID, lot: LOT_ID, slots: B_SLOTS,
      }))],
    });
    assert.equal(createHttpB.status, 201);
    const httpOrderB = createHttpB.json<{ order: { id: string } }>().order;
    await call(port, `/splits/orders/${httpOrderB.id}/confirm`, { method: 'POST' });
    const httpBeltBResp = await call(port, `/splits/orders/${httpOrderB.id}/belt`);
    assert.equal(httpBeltBResp.status, 200);
    await writeFile(join(dir, 'httpB.belt'), httpBeltBResp.body);

    // 确认丢失重试：两次确认/取带字节完全一致；相交请求 409；建单幂等。
    await call(port, `/splits/orders/${httpOrderA.id}/confirm`, { method: 'POST' });
    const httpBeltARetry = await call(port, `/splits/orders/${httpOrderA.id}/belt`);
    assert.deepEqual(httpBeltARetry.body, httpBeltA.body);
    const overlapHttp = await call(port, '/splits/orders', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      chunks: [Buffer.from(JSON.stringify({
        requestId: 'HTTP-C', recipient: 'HTTP-GAMMA', station: STATION_ID, lot: LOT_ID, slots: [A_SLOTS[0]!, 777],
      }))],
    });
    assert.equal(overlapHttp.status, 409);
    assert.equal(overlapHttp.json<{ error: string }>().error, 'slot-conflict');
    const createAReplay = await call(port, '/splits/orders', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      chunks: [Buffer.from(JSON.stringify({
        requestId: 'HTTP-A', recipient: 'HTTP-ALPHA', station: STATION_ID, lot: LOT_ID, slots: A_SLOTS,
      }))],
    });
    assert.equal(createAReplay.status, 200);
    assert.equal(createAReplay.json<{ order: { id: string } }>().order.id, httpOrderA.id);
    stage({ 阶段: 'HTTP 同带生成传输验明与幂等', httpABytes: httpBeltA.body.length, budget: SPLIT_BELT_LIMIT });

    // 6) 首笔分装后源批新添冲突证据：已确认件仍按原凭据验证。
    const conflictSeq = 2047; // 不在 A/B 的 32 个槽位中
    const conflictSample = samples[conflictSeq - 1]!;
    const conflictFrame = encodeFrame({ ...conflictSample, sugarMilli: 1_000 }, 2);
    const conflictUpload = await upload(port, conflictFrame);
    assert.equal(conflictUpload.status, 201);
    assert.equal(conflictUpload.json<{ receipt: { counts: { conflict: number } } }>().receipt.counts.conflict, 1);
    const conflictLot = (await call(port, `/lots/${STATION_ID}/${LOT_ID}`)).json<{ status: string; conflicts: number[] }>();
    assert.equal(conflictLot.status, 'conflict');
    assert.deepEqual(conflictLot.conflicts, [conflictSeq]);

    const recheckA = await cli(['split-verify', join(dir, 'httpA.belt'), '--trust', join(dir, 'server-trust.pub')]);
    assert.equal(recheckA.code, 0, recheckA.stderr);
    assert.equal(parseCliJson(recheckA.stdout).attested, true);
    const recheckB = await cli(['split-verify', join(dir, 'httpB.belt'), '--trust', join(dir, 'server-trust.pub')]);
    assert.equal(recheckB.code, 0, recheckB.stderr);

    // 7) 未确认请求先占位，确认时重核资格；待核槽不得流向新交付。
    const pendingD = await call(port, '/splits/orders', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      chunks: [Buffer.from(JSON.stringify({
        requestId: 'HTTP-D', recipient: 'HTTP-DELTA', station: STATION_ID, lot: LOT_ID, slots: [2045, 2046],
      }))],
    });
    assert.equal(pendingD.status, 201);
    const orderD = pendingD.json<{ order: { id: string } }>().order;
    const reserveClash = await call(port, '/splits/orders', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      chunks: [Buffer.from(JSON.stringify({
        requestId: 'HTTP-E', recipient: 'HTTP-EPSILON', station: STATION_ID, lot: LOT_ID, slots: [2046],
      }))],
    });
    assert.equal(reserveClash.status, 409);
    assert.equal(reserveClash.json<{ error: string }>().error, 'slot-conflict');
    const conflict2046 = encodeFrame({ ...samples[2046 - 1]!, massMg: 1 }, 2);
    await upload(port, conflict2046);
    const confirmD = await call(port, `/splits/orders/${orderD.id}/confirm`, { method: 'POST' });
    assert.equal(confirmD.status, 409);
    assert.equal(confirmD.json<{ error: string }>().error, 'order-ineligible');
    const orderDState = (await call(port, `/splits/orders/${orderD.id}`)).json<{ status: string }>();
    assert.equal(orderDState.status, 'rejected');
    const lateRequest = await call(port, '/splits/orders', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      chunks: [Buffer.from(JSON.stringify({
        requestId: 'HTTP-F', recipient: 'HTTP-ZETA', station: STATION_ID, lot: LOT_ID, slots: [2046],
      }))],
    });
    assert.equal(lateRequest.status, 409);
    assert.equal(lateRequest.json<{ error: string }>().error, 'order-ineligible');

    // 8) 回查源批：已分配/未分配/取证不足据实对账。
    const reconcile1 = (await call(port, `/splits/${STATION_ID}/${LOT_ID}/reconcile`)).json<{
      counts: { allocated: number; reserved: number; unallocated: number; insufficient: number };
      ranges: { allocated: { first: number; last: number }[]; insufficient: { first: number; last: number }[] };
      allocatedChanged: number[]; pending: unknown[];
    }>();
    assert.deepEqual(reconcile1.counts, { allocated: 32, reserved: 0, unallocated: 2014, insufficient: 2 });
    const allocatedExpanded = expandRanges(reconcile1.ranges.allocated);
    assert.deepEqual(allocatedExpanded.sort((a, b) => a - b), [...A_SLOTS, ...B_SLOTS].sort((a, b) => a - b));
    assert.deepEqual(reconcile1.ranges.insufficient, [{ first: 2046, last: 2047 }]);
    assert.deepEqual(reconcile1.allocatedChanged, []);
    assert.equal(reconcile1.pending.length, 0);
    stage({ 阶段: '冲突后对账', counts: reconcile1.counts, insufficient: reconcile1.ranges.insufficient });

    // 9) 重启服务：台账、带字节与包装站锚点持久化，已确认件仍是同一凭据。
    await stopServer(server);
    server = undefined;
    const restarted = await startServer(serverData);
    server = restarted.child;
    const port2 = restarted.port;
    const trust2 = (await call(port2, '/splits/trust')).json<{ keyId: string }>();
    assert.equal(trust2.keyId, serverTrust.keyId);
    const orderAafter = (await call(port2, `/splits/orders/${httpOrderA.id}`)).json<{ status: string; beltSha256: string }>();
    assert.equal(orderAafter.status, 'confirmed');
    assert.equal(orderAafter.beltSha256, confirmInfo.beltSha256);
    const beltAfterRestart = await call(port2, `/splits/orders/${httpOrderA.id}/belt`);
    assert.deepEqual(beltAfterRestart.body, httpBeltA.body);
    const reconcile2 = (await call(port2, `/splits/${STATION_ID}/${LOT_ID}/reconcile`)).json<{
      counts: { allocated: number; reserved: number; unallocated: number; insufficient: number };
    }>();
    assert.deepEqual(reconcile2.counts, { allocated: 32, reserved: 0, unallocated: 2014, insufficient: 2 });
    stage({ 阶段: '重启后凭据与对账保持', keyIdSame: true, beltIdentical: true });

    stage({
      阶段: 'split-acceptance-ok',
      sourceSlots: SOURCE_SLOTS,
      recipientSlots: A_SLOTS.length,
      budgetLimitBytes: SPLIT_BELT_LIMIT,
      cliBeltABytes: infoA.bytes,
      httpBeltABytes: httpBeltA.body.length,
      maxBudgetHeadroomKiB: Number(((SPLIT_BELT_LIMIT - Math.max(infoA.bytes, httpBeltA.body.length)) / 1024).toFixed(2)),
      properties: [
        '非连续槽位', '坏帧源仅一致测量可配货', '首笔证明稳定承诺全槽', '离线 Ed25519 验签+Merkle 归属',
        '篡改测量即使内封签正确也被发现', '截断/声明不符拒绝', '槽位独占与相交互斥', '重试同凭据',
        '冲突后已确认件按原凭据验证', '未确认请求重核资格', '三段对账', '重启持久化', '原带封签格式不变',
      ],
    });
  } finally {
    try {
      if (server) {
        await stopServer(server);
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
}

main().catch(error => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exitCode = 1;
});
