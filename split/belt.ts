import { createHash, type KeyObject } from 'node:crypto';
import { crc32 } from 'node:zlib';
import { encodeFrame, TapeDecoder } from '../wire/framing.js';
import { sealDigest } from '../grading/policy.js';
import {
  isIdentifier,
  isVersion,
  MAX_SAMPLES,
  type OpenRecord,
  type SampleRecord,
  type Version,
} from '../wire/record.js';
import {
  checkMerkleProof,
  decodeProofs,
  encodeProofs,
  parseCertificateBytes,
  slotLeaf,
  verifyCertificate,
  type CertificateClaims,
  type SignedCertificate,
  type SlotProof,
} from './commitment.js';

/**
 * 分装带容器（orchard-split/1）。
 *
 * 同一份字节同时用于：包装站生成落盘、HTTP 传输、收货方离线验明与 24 KiB
 * 大小预算核对。容器内包含：
 *   DECL   分装声明（订单、收货方、有序原槽位列表）
 *   TAPE   复用既有帧协议的本分装带（delivery-local 开批/测量/封签，
 *          测量帧保留源批原始槽位号，可不连续）
 *   CERT   首笔分装时生效的源批受信证明（稳定不变）
 *   SIG    包装站对证明的 Ed25519 签名
 *   PROOFS 每个交付槽位相对证明 Merkle 根的包含证明
 *
 * 容器末尾 32 字节是此前全部字节的 SHA-256；每段另有 CRC32，
 * 截断、长度越界、段 CRC 错误都会以可定位坐标拒绝。
 */

export const BELT_MAGIC = Buffer.from([0x4f, 0x53, 0x50, 0x31]); // OSP1
export const BELT_VERSION = 1;
export const SPLIT_BELT_LIMIT = 24 * 1024;

const TAG_DECL = 1;
const TAG_TAPE = 2;
const TAG_CERT = 3;
const TAG_SIG = 4;
const TAG_PROOFS = 5;
const TRAILER_BYTES = 32;
const SECTION_HEADER = 1 + 4;

export class SplitBeltError extends Error {
  constructor(
    readonly code: string,
    readonly position: number,
    readonly details?: Record<string, unknown>,
  ) {
    super(`字节 ${position}：${code}`);
  }
}

export type SplitDeclaration = {
  format: 'orchard-split-decl/1';
  orderId: string;
  requestId: string;
  recipient: string;
  station: string;
  lot: string;
  plan: 'fresh' | 'processing';
  sourceExpected: number;
  tapeVersion: Version;
  /** 有序、去重、可非连续的源批槽位号，与 TAPE 段测量帧一一对应。 */
  slots: number[];
  /** 订单创建时确定的时间戳，保证重试再生的带字节确定一致。 */
  createdAt: string;
};

export type ParsedSection = { tag: number; payload: Buffer; start: number; end: number };
export type ParsedBelt = {
  version: number;
  sections: ParsedSection[];
  prefixEnd: number;
  trailerStart: number;
  beltDigest: string;
};

function sectionBuffer(tag: number, payload: Buffer): Buffer {
  const head = Buffer.alloc(SECTION_HEADER);
  head.writeUInt8(tag, 0);
  head.writeUInt32BE(payload.length, 1);
  const check = Buffer.alloc(4);
  check.writeUInt32BE(crc32(Buffer.concat([head, payload])));
  return Buffer.concat([head, payload, check]);
}

export function encodeContainer(sections: readonly { tag: number; payload: Buffer }[]): Buffer {
  const prefix = Buffer.concat([BELT_MAGIC, Buffer.from([BELT_VERSION])]);
  const body = Buffer.concat(sections.map(s => sectionBuffer(s.tag, s.payload)));
  const beforeTrailer = Buffer.concat([prefix, body]);
  const trailer = createHash('sha256').update(beforeTrailer).digest();
  return Buffer.concat([beforeTrailer, trailer]);
}

/** 严格解析容器外壳；任何截断或结构异常都抛 SplitBeltError。 */
export function parseContainer(bytes: Buffer): ParsedBelt {
  if (bytes.length < BELT_MAGIC.length + 1 + TRAILER_BYTES) {
    throw new SplitBeltError('split-truncated', bytes.length);
  }
  if (!bytes.subarray(0, BELT_MAGIC.length).equals(BELT_MAGIC)) {
    throw new SplitBeltError('split-magic', 0);
  }
  const version = bytes.readUInt8(BELT_MAGIC.length);
  if (version !== BELT_VERSION) {
    throw new SplitBeltError('split-version', BELT_MAGIC.length, { version });
  }
  const prefixEnd = BELT_MAGIC.length + 1;
  const trailerStart = bytes.length - TRAILER_BYTES;
  const expectedDigest = createHash('sha256').update(bytes.subarray(0, trailerStart)).digest();
  if (!bytes.subarray(trailerStart).equals(expectedDigest)) {
    throw new SplitBeltError('split-trailer', trailerStart);
  }
  const sections: ParsedSection[] = [];
  let offset = prefixEnd;
  while (offset < trailerStart) {
    const start = offset;
    if (trailerStart - offset < SECTION_HEADER + 4) {
      throw new SplitBeltError('split-truncated', offset);
    }
    const tag = bytes.readUInt8(offset);
    const length = bytes.readUInt32BE(offset + 1);
    offset += SECTION_HEADER;
    if (length > trailerStart - offset - 4) {
      throw new SplitBeltError('section-length', start + 1, { tag, length });
    }
    const payload = bytes.subarray(offset, offset + length);
    offset += length;
    const crcAt = offset;
    const expectedCrc = crc32(bytes.subarray(start, crcAt));
    const actualCrc = bytes.readUInt32BE(crcAt);
    if (expectedCrc !== actualCrc) {
      throw new SplitBeltError('section-crc', crcAt, { tag });
    }
    offset += 4;
    sections.push({ tag, payload: Buffer.from(payload), start, end: offset });
  }
  if (offset !== trailerStart) {
    throw new SplitBeltError('split-trailing', offset);
  }
  return {
    version,
    sections,
    prefixEnd,
    trailerStart,
    beltDigest: createHash('sha256').update(bytes).digest('hex'),
  };
}

export function readDeclaration(bytes: Buffer): SplitDeclaration {
  let value: unknown;
  try {
    value = JSON.parse(bytes.toString('utf8')) as unknown;
  } catch {
    throw new SplitBeltError('declaration-json', 0);
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new SplitBeltError('declaration-schema', 0);
  }
  const d = value as Record<string, unknown>;
  const fail = (field: string): never => {
    throw new SplitBeltError('declaration-field', 0, { field });
  };
  if (d.format !== 'orchard-split-decl/1') fail('format');
  for (const field of ['orderId', 'requestId', 'recipient', 'station', 'lot', 'createdAt'] as const) {
    if (typeof d[field] !== 'string' || (d[field] as string).length === 0) fail(field);
  }
  if (!isIdentifier(d.station as string) || !isIdentifier(d.lot as string)) fail('identity');
  if (d.plan !== 'fresh' && d.plan !== 'processing') fail('plan');
  if (!isVersion(d.tapeVersion as number)) fail('tapeVersion');
  if (typeof d.sourceExpected !== 'number' || !Number.isSafeInteger(d.sourceExpected) ||
      d.sourceExpected < 1 || d.sourceExpected > MAX_SAMPLES) {
    fail('sourceExpected');
  }
  const rawSlots: unknown = d.slots;
  if (!Array.isArray(rawSlots) || rawSlots.length === 0 || rawSlots.length > MAX_SAMPLES) {
    throw new SplitBeltError('declaration-field', 0, { field: 'slots' });
  }
  const slots = rawSlots.map((value: unknown, index: number): number => {
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1 || value > MAX_SAMPLES) {
      throw new SplitBeltError('declaration-slot', 0, { index });
    }
    return value;
  });
  if (new Set(slots).size !== slots.length) {
    throw new SplitBeltError('declaration-duplicate-slots', 0);
  }
  if (slots.some(seq => seq > (d.sourceExpected as number))) {
    throw new SplitBeltError('declaration-slot-range', 0);
  }
  const recipient = d.recipient as string;
  if (recipient.length > 64 || /[\x00-\x1f]/.test(recipient)) {
    fail('recipient');
  }
  return {
    format: 'orchard-split-decl/1',
    orderId: d.orderId as string,
    requestId: d.requestId as string,
    recipient,
    station: d.station as string,
    lot: d.lot as string,
    plan: d.plan as SplitDeclaration['plan'],
    sourceExpected: d.sourceExpected as number,
    tapeVersion: d.tapeVersion as Version,
    slots,
    createdAt: d.createdAt as string,
  };
}

export type BuildBeltInput = {
  declaration: SplitDeclaration;
  /** 与 declaration.slots 同序的测量记录，seq 必须等于对应槽号。 */
  selected: readonly SampleRecord[];
  certificate: SignedCertificate;
  proofs: readonly SlotProof[];
};

/** 生成整份分装带字节（确定性：无时间戳/随机量，时间来自声明与证明）。 */
export function buildSplitBelt(input: BuildBeltInput): Buffer {
  const { declaration, selected, certificate, proofs } = input;
  if (selected.length !== declaration.slots.length || proofs.length !== declaration.slots.length) {
    throw new SplitBeltError('build-arity', 0);
  }
  for (let i = 0; i < selected.length; i++) {
    if (selected[i]!.seq !== declaration.slots[i]) {
      throw new SplitBeltError('build-slot-order', 0, { index: i });
    }
  }
  const deliveryOpen: OpenRecord = {
    station: declaration.station,
    lot: declaration.lot,
    kind: 'open',
    seq: 0,
    plan: declaration.plan,
    expected: declaration.slots.length,
  };
  const digest = sealDigest(deliveryOpen, selected);
  const deliverySeal = {
    station: declaration.station,
    lot: declaration.lot,
    kind: 'seal' as const,
    seq: declaration.slots.length + 1,
    count: declaration.slots.length,
    digest,
  };
  const frames = [deliveryOpen, ...selected, deliverySeal].map(record =>
    encodeFrame(record, declaration.tapeVersion));
  const tape = Buffer.concat(frames);
  const declarationBytes = Buffer.from(JSON.stringify(declaration), 'utf8');
  return encodeContainer([
    { tag: TAG_DECL, payload: declarationBytes },
    { tag: TAG_TAPE, payload: tape },
    { tag: TAG_CERT, payload: certificate.bytes },
    { tag: TAG_SIG, payload: certificate.signature },
    { tag: TAG_PROOFS, payload: encodeProofs(proofs) },
  ]);
}

export type SlotCheck = { seq: number; proofOk: boolean };

export type BeltVerification = {
  ok: boolean;
  attested: boolean;
  bytes: number;
  beltDigest: string;
  declaration: SplitDeclaration;
  tapeVersion: Version;
  frameCount: number;
  innerSealDigest: string;
  innerSealValid: boolean;
  innerSlots: number[];
  certificate: CertificateClaims;
  signatureValid: boolean | null;
  trustedKeyId: string | null;
  slotChecks: SlotCheck[];
  commitmentAllOk: boolean;
  withinBudget: boolean;
  budgetLimit: number;
};

function requireSection(sections: ParsedSection[], tag: number, code: string): ParsedSection {
  const matches = sections.filter(section => section.tag === tag);
  if (matches.length === 0) {
    throw new SplitBeltError(code, 0);
  }
  if (matches.length > 1) {
    throw new SplitBeltError(`duplicate-section-${tag}`, matches[1]!.start);
  }
  return matches[0]!;
}

/**
 * 离线验明：只依赖 belt 字节与（可选的）预先可信公钥，不访问包装站、
 * 不下载原批、不接触其他收货方的测量。
 */
export function verifySplitBelt(
  belt: Buffer,
  trustedKeys: readonly KeyObject[] = [],
): BeltVerification {
  const parsed = parseContainer(belt);
  const declSection = requireSection(parsed.sections, TAG_DECL, 'missing-declaration');
  const tapeSection = requireSection(parsed.sections, TAG_TAPE, 'missing-tape');
  const certSection = requireSection(parsed.sections, TAG_CERT, 'missing-certificate');
  const sigSection = requireSection(parsed.sections, TAG_SIG, 'missing-signature');
  const proofsSection = requireSection(parsed.sections, TAG_PROOFS, 'missing-proofs');

  const declaration = readDeclaration(declSection.payload);

  if (sigSection.payload.length !== 64) {
    throw new SplitBeltError('signature-length', sigSection.start, { length: sigSection.payload.length });
  }
  const certificate: SignedCertificate = {
    bytes: certSection.payload,
    signature: sigSection.payload,
    claims: parseCertificateBytes(certSection.payload),
  };
  const claims = certificate.claims;
  if (claims.station !== declaration.station || claims.lot !== declaration.lot ||
      claims.plan !== declaration.plan || claims.expected !== declaration.sourceExpected) {
    throw new SplitBeltError('certificate-declaration-mismatch', certSection.start);
  }

  // 解码内嵌分选带：逐帧走既有 CRC/转义/字段协议，并核对流的物理连续性。
  const scanner = new TapeDecoder();
  const outcomes = [];
  let nextOffset = 0;
  for (const frame of scanner.write(tapeSection.payload)) {
    if (frame.status === 'invalid') {
      throw new SplitBeltError(`inner-${frame.code}`, tapeSection.start + frame.start);
    }
    if (frame.start !== nextOffset) {
      throw new SplitBeltError('inner-empty-segment', tapeSection.start + nextOffset);
    }
    outcomes.push(frame);
    nextOffset = frame.end;
  }
  const tail = scanner.finish();
  if (tail?.status === 'invalid') {
    throw new SplitBeltError(`inner-${tail.code}`, tapeSection.start + tail.start);
  }
  if (nextOffset !== tapeSection.payload.length) {
    throw new SplitBeltError('inner-trailing-bytes', tapeSection.start + nextOffset);
  }
  if (outcomes.length !== declaration.slots.length + 2) {
    throw new SplitBeltError('frame-count', tapeSection.start, {
      expected: declaration.slots.length + 2,
      actual: outcomes.length,
    });
  }
  const first = outcomes[0];
  const last = outcomes[outcomes.length - 1];
  if (!first || first.record.kind !== 'open') {
    throw new SplitBeltError('missing-open', tapeSection.start);
  }
  if (!last || last.record.kind !== 'seal') {
    throw new SplitBeltError('missing-seal', tapeSection.start);
  }
  if (first.version !== declaration.tapeVersion ||
      outcomes.some(frame => frame.version !== declaration.tapeVersion)) {
    throw new SplitBeltError('mixed-version', tapeSection.start);
  }
  if (first.record.station !== declaration.station || first.record.lot !== declaration.lot ||
      first.record.plan !== declaration.plan || first.record.expected !== declaration.slots.length) {
    throw new SplitBeltError('open-declaration-mismatch', tapeSection.start);
  }

  const samples: SampleRecord[] = [];
  for (let i = 1; i < outcomes.length - 1; i++) {
    const frame = outcomes[i]!;
    if (frame.record.kind !== 'sample') {
      throw new SplitBeltError('expected-sample', tapeSection.start + frame.start, { index: i });
    }
    samples.push(frame.record);
  }
  const innerSlots = samples.map(sample => sample.seq);
  if (innerSlots.length !== declaration.slots.length ||
      innerSlots.some((seq, i) => seq !== declaration.slots[i])) {
    // 分装声明（装箱单）与实带槽位不一致：必须拒绝。
    throw new SplitBeltError('declaration-mismatch', tapeSection.start, {
      declarationSlots: declaration.slots,
      tapeSlots: innerSlots,
    });
  }

  const deliveryOpen: OpenRecord = {
    station: declaration.station,
    lot: declaration.lot,
    kind: 'open',
    seq: 0,
    plan: declaration.plan,
    expected: declaration.slots.length,
  };
  const expectedInnerDigest = sealDigest(deliveryOpen, samples);
  const sealRecord = last.record;
  if (sealRecord.count !== declaration.slots.length || sealRecord.seq !== declaration.slots.length + 1 ||
      sealRecord.digest !== expectedInnerDigest) {
    throw new SplitBeltError('inner-seal-check', tapeSection.start + last.start, {
      expectedDigest: expectedInnerDigest,
      actualDigest: sealRecord.digest,
    });
  }

  // Merkle 承诺核对：即使内封签被重新计算，只要测量与首笔证明的承诺不符就拒绝。
  const proofs = decodeProofs(proofsSection.payload);
  if (proofs.length !== declaration.slots.length) {
    throw new SplitBeltError('proof-count', proofsSection.start);
  }
  const root = Buffer.from(claims.root, 'hex');
  const slotChecks: SlotCheck[] = declaration.slots.map((seq, i) => {
    const sample = samples[i]!;
    const proof = proofs[i]!;
    if (proof.seq !== seq) {
      throw new SplitBeltError('proof-slot-mismatch', proofsSection.start, { seq, proofSeq: proof.seq });
    }
    const leaf = slotLeaf(sample);
    const proofOk = checkMerkleProof(leaf, proof, root);
    return { seq, proofOk };
  });
  const commitmentAllOk = slotChecks.every(check => check.proofOk);
  if (!commitmentAllOk) {
    const bad = slotChecks.filter(check => !check.proofOk).map(check => check.seq);
    throw new SplitBeltError('commitment-mismatch', proofsSection.start, { slots: bad, root: claims.root });
  }

  let signatureValid: boolean | null = null;
  let trustedKeyId: string | null = null;
  if (trustedKeys.length > 0) {
    const matched = verifyCertificate(certificate, trustedKeys);
    if (!matched) {
      throw new SplitBeltError('certificate-signature', certSection.start, { keyId: claims.keyId });
    }
    signatureValid = true;
    trustedKeyId = claims.keyId;
  }

  return {
    ok: true,
    attested: signatureValid === true,
    bytes: belt.length,
    beltDigest: parsed.beltDigest,
    declaration,
    tapeVersion: declaration.tapeVersion,
    frameCount: outcomes.length,
    innerSealDigest: sealRecord.digest,
    innerSealValid: true,
    innerSlots,
    certificate: claims,
    signatureValid,
    trustedKeyId,
    slotChecks,
    commitmentAllOk: true,
    withinBudget: belt.length <= SPLIT_BELT_LIMIT,
    budgetLimit: SPLIT_BELT_LIMIT,
  };
}

/** 不抛异常的验带包装，供 CLI/HTTP 统一输出 JSON。 */
export function inspectSplitBelt(
  belt: Buffer,
  trustedKeys: readonly KeyObject[] = [],
): BeltVerification {
  return verifySplitBelt(belt, trustedKeys);
}
