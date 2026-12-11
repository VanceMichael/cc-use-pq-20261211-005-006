import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { LotStatus, Review } from '../grading/lots.js';
import { missingRanges } from '../grading/policy.js';
import {
  isIdentifier,
  isRepresentable,
  MAX_SAMPLES,
  lotKey,
  type LotIdentity,
  type SampleRecord,
  type Version,
} from '../wire/record.js';
import {
  merkleProof,
  merkleRoot,
  signCertificate,
  slotLeaf,
  type CertificateClaims,
  type SignedCertificate,
  type SlotProof,
} from './commitment.js';
import { buildSplitBelt, verifySplitBelt, type BeltVerification, type SplitDeclaration } from './belt.js';
import { StationKeyStore } from './keys.js';

export const SPLIT_LEDGER_FORMAT = 'orchard-split-ledger/1';
export const MAX_ORDERS = 512;
export const MAX_RECIPIENT_BYTES = 64;
const LEDGER_FILE = 'split-ledger.json';
const BELTS_DIR = 'belts';

export class SplitDomainError extends Error {
  constructor(
    readonly code: string,
    readonly status: number,
    readonly details?: Record<string, unknown>,
  ) {
    super(code);
  }
}

export class SplitStoreError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

export type OrderStatus = 'pending' | 'confirmed' | 'rejected';

export type OrderInput = {
  requestId?: string | undefined;
  recipient: string;
  station: string;
  lot: string;
  slots: number[];
  version?: Version | undefined;
  createdAt?: string | undefined;
};

export type RejectionInfo = { code: string; details?: Record<string, unknown> | undefined };

export type OrderRecord = {
  id: string;
  requestId: string;
  recipient: string;
  station: string;
  lot: string;
  slots: number[];
  version: Version;
  status: OrderStatus;
  createdAt: string;
  confirmedAt: string | null;
  rejection: RejectionInfo | null;
  beltSha256: string | null;
  beltBytes: number | null;
  certificateKeyId: string | null;
};

export type Allocation = {
  seq: number;
  orderId: string;
  recipient: string;
  beltSha256: string;
  at: string;
};

export type LotLedger = {
  station: string;
  lot: string;
  certificate: CertificateClaims | null;
  certBytesB64: string | null;
  certSignatureB64: string | null;
  /** 首笔证明激活时核验通过的全量槽位快照，后续分装只从这份承诺快照出带。 */
  certifiedSamples: SampleRecord[];
  firstOrderId: string | null;
  allocations: Record<string, Allocation>;
};

export type LedgerFile = {
  format: typeof SPLIT_LEDGER_FORMAT;
  orders: OrderRecord[];
  lots: Record<string, LotLedger>;
  requestIds: Record<string, string>;
};

export type SourceSnapshot = {
  review: Review;
  uniqueAt: (seq: number) => SampleRecord | undefined;
};

export interface SourceReader {
  snapshot(identity: LotIdentity): SourceSnapshot | undefined | Promise<SourceSnapshot | undefined>;
}

export type RangeBucket = { first: number; last: number };

export type Reconciliation = {
  station: string;
  lot: string;
  expected: number | null;
  sourceStatus: LotStatus | null;
  sourceDigest: string | null;
  certificate: {
    keyId: string;
    root: string;
    sourceSeal: string;
    firstOrderId: string;
    createdAt: string;
  } | null;
  counts: { allocated: number; reserved: number; unallocated: number; insufficient: number };
  ranges: {
    allocated: RangeBucket[];
    reserved: RangeBucket[];
    unallocated: RangeBucket[];
    insufficient: RangeBucket[];
  };
  allocations: Allocation[];
  pending: { orderId: string; recipient: string; slots: number[]; staleSlots: number[] }[];
  allocatedChanged: number[];
  orders: OrderRecord[];
};

function emptyLedger(): LedgerFile {
  return { format: SPLIT_LEDGER_FORMAT, orders: [], lots: {}, requestIds: {} };
}

function nowIso(): string {
  return new Date().toISOString();
}

function newOrderId(): string {
  return `ORD-${randomBytes(10).toString('hex')}`;
}

function newRequestId(): string {
  return `REQ-${randomBytes(8).toString('hex')}`;
}

function validateRequestId(value: string): boolean {
  return value.length >= 1 && value.length <= 80 && /^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(value);
}

export function validateOrderInput(input: unknown): OrderInput {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    throw new SplitDomainError('invalid-order', 400);
  }
  const data = input as Record<string, unknown>;
  if (typeof data.recipient !== 'string' || data.recipient.trim().length === 0 ||
      Buffer.byteLength(data.recipient, 'utf8') > MAX_RECIPIENT_BYTES ||
      /[\x00-\x1f]/.test(data.recipient)) {
    throw new SplitDomainError('invalid-recipient', 400);
  }
  if (typeof data.station !== 'string' || !isIdentifier(data.station) ||
      typeof data.lot !== 'string' || !isIdentifier(data.lot)) {
    throw new SplitDomainError('invalid-identity', 400);
  }
  if (!Array.isArray(data.slots) || data.slots.length === 0 || data.slots.length > MAX_SAMPLES) {
    throw new SplitDomainError('invalid-slots', 400);
  }
  const slots: number[] = [];
  const seen = new Set<number>();
  for (const raw of data.slots) {
    if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw < 1 || raw > MAX_SAMPLES) {
      throw new SplitDomainError('invalid-slot', 400);
    }
    if (seen.has(raw)) {
      throw new SplitDomainError('duplicate-slots', 400, { slot: raw });
    }
    seen.add(raw);
    slots.push(raw);
  }
  let version: Version = 2;
  if (data.version !== undefined) {
    if (data.version !== 1 && data.version !== 2) {
      throw new SplitDomainError('invalid-version', 400);
    }
    version = data.version;
  }
  let requestId: string | undefined;
  const rawRequestId = data.requestId ?? data.orderId;
  if (rawRequestId !== undefined) {
    if (typeof rawRequestId !== 'string' || !validateRequestId(rawRequestId)) {
      throw new SplitDomainError('invalid-request-id', 400);
    }
    requestId = rawRequestId;
  }
  let createdAt: string | undefined;
  if (data.createdAt !== undefined) {
    if (typeof data.createdAt !== 'string' || Number.isNaN(Date.parse(data.createdAt))) {
      throw new SplitDomainError('invalid-created-at', 400);
    }
    createdAt = new Date(data.createdAt).toISOString();
  }
  return { requestId, recipient: data.recipient, station: data.station, lot: data.lot, slots, version, createdAt };
}

/** 状态目录中的台账与带文件持久化。 */
export class SplitStore {
  readonly ledgerPath: string;
  readonly beltsDirectory: string;

  constructor(readonly directory: string) {
    this.ledgerPath = join(directory, LEDGER_FILE);
    this.beltsDirectory = join(directory, BELTS_DIR);
  }

  async init(): Promise<void> {
    await mkdir(this.directory, { mode: 0o700, recursive: true });
    await mkdir(this.beltsDirectory, { mode: 0o700, recursive: true });
  }

  async #ensureLedgerDirectory(): Promise<void> {
    await mkdir(this.directory, { mode: 0o700, recursive: true });
  }

  async loadLedger(): Promise<LedgerFile> {
    let bytes: Buffer;
    try {
      bytes = await readFile(this.ledgerPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        return emptyLedger();
      }
      throw new SplitStoreError('corrupt-ledger');
    }
    let value: unknown;
    try {
      value = JSON.parse(bytes.toString('utf8')) as unknown;
    } catch {
      throw new SplitStoreError('corrupt-ledger');
    }
    if (typeof value !== 'object' || value === null || Array.isArray(value) ||
        (value as LedgerFile).format !== SPLIT_LEDGER_FORMAT ||
        !Array.isArray((value as LedgerFile).orders) ||
        typeof (value as LedgerFile).lots !== 'object' ||
        (value as LedgerFile).lots === null ||
        typeof (value as LedgerFile).requestIds !== 'object') {
      throw new SplitStoreError('corrupt-ledger');
    }
    return value as LedgerFile;
  }

  async saveLedger(ledger: LedgerFile): Promise<void> {
    await this.#ensureLedgerDirectory();
    const temp = join(this.directory, `.split-ledger-pending-${randomBytes(8).toString('hex')}.tmp`);
    const payload = Buffer.from(JSON.stringify(ledger, null, 2), 'utf8');
    await writeFile(temp, payload, { mode: 0o600 });
    await rename(temp, this.ledgerPath);
  }

  beltPath(orderId: string): string {
    if (!/^ORD-[0-9a-f]{20}$/.test(orderId)) {
      throw new SplitStoreError('bad-order-id');
    }
    return join(this.beltsDirectory, `${orderId}.belt`);
  }

  async readBelt(orderId: string): Promise<Buffer> {
    return readFile(this.beltPath(orderId));
  }

  async putBelt(orderId: string, bytes: Buffer): Promise<void> {
    await mkdir(this.beltsDirectory, { mode: 0o700, recursive: true });
    const finalPath = this.beltPath(orderId);
    const temp = join(this.beltsDirectory, `.pending-${randomBytes(8).toString('hex')}.belt`);
    await writeFile(temp, bytes, { mode: 0o600 });
    await rename(temp, finalPath);
  }
}

function expandRanges(ranges: readonly RangeBucket[]): Set<number> {
  const set = new Set<number>();
  for (const range of ranges) {
    for (let seq = range.first; seq <= range.last; seq++) {
      set.add(seq);
    }
  }
  return set;
}

export class SplitManager {
  readonly keys: StationKeyStore;
  #queue: Promise<unknown> = Promise.resolve();

  private constructor(
    readonly store: SplitStore,
    readonly source: SourceReader,
    keys?: StationKeyStore,
  ) {
    this.keys = keys ?? new StationKeyStore(store.directory);
  }

  static async open(stateDirectory: string, source: SourceReader): Promise<SplitManager> {
    const store = new SplitStore(stateDirectory);
    const manager = new SplitManager(store, source);
    await manager.store.loadLedger(); // 提前暴露损坏台账；目录在首次写入时才创建
    return manager;
  }

  /** CLI 用：显式指定包装站私钥 PEM（可不依赖状态目录密钥文件）。 */
  static withPrivateKey(stateDirectory: string, source: SourceReader, privatePem: string, publicPem?: string): Promise<SplitManager> {
    const store = new SplitStore(stateDirectory);
    const keys = new StationKeyStore(stateDirectory);
    const manager = new SplitManager(store, source, keys);
    return (async () => {
      await keys.loadPrivate(privatePem, publicPem);
      await store.loadLedger();
      return manager;
    })();
  }

  #run<T>(operation: () => Promise<T> | T): Promise<T> {
    const work = this.#queue.then(operation);
    this.#queue = work.catch(() => undefined);
    return work;
  }

  async trustInfo(): Promise<{ keyId: string; publicKeyPem: string }> {
    const keys = await this.keys.ensure();
    return { keyId: keys.keyId, publicKeyPem: keys.publicPem };
  }

  async #snapshot(identity: LotIdentity): Promise<SourceSnapshot> {
    const snapshot = await this.source.snapshot(identity);
    if (!snapshot) {
      throw new SplitDomainError('split-lot-not-found', 404, { station: identity.station, lot: identity.lot });
    }
    return snapshot;
  }

  #lotState(ledger: LedgerFile, identity: LotIdentity): LotLedger {
    const key = lotKey(identity);
    let state = ledger.lots[key];
    if (!state) {
      state = {
        station: identity.station,
        lot: identity.lot,
        certificate: null,
        certBytesB64: null,
        certSignatureB64: null,
        certifiedSamples: [],
        firstOrderId: null,
        allocations: {},
      };
      ledger.lots[key] = state;
    }
    return state;
  }

  /** 创建配货请求（装箱单）。请求即占位：未确认期间槽位也不得被其他订单取用。 */
  async createOrder(rawInput: unknown): Promise<{ order: OrderRecord; replay: boolean }> {
    const input = validateOrderInput(rawInput);
    const identity: LotIdentity = { station: input.station, lot: input.lot };
    return this.#run(async () => {
      const ledger = await this.store.loadLedger();
      const requestId = input.requestId ?? newRequestId();
      const existingId = ledger.requestIds[requestId];
      if (existingId) {
        const existing = ledger.orders.find(order => order.id === existingId);
        if (!existing) {
          throw new SplitStoreError('corrupt-ledger');
        }
        const fingerprint = JSON.stringify([
          existing.recipient, existing.station, existing.lot,
          [...existing.slots].sort((a, b) => a - b), existing.version,
        ]);
        const incoming = JSON.stringify([
          input.recipient, input.station, input.lot,
          [...input.slots].sort((a, b) => a - b), input.version ?? 2,
        ]);
        if (fingerprint !== incoming) {
          throw new SplitDomainError('request-id-conflict', 409, { requestId });
        }
        return { order: cloneOrder(existing), replay: true };
      }
      if (ledger.orders.length >= MAX_ORDERS) {
        throw new SplitDomainError('order-capacity', 507, { maximum: MAX_ORDERS });
      }

      const snapshot = await this.#snapshot(identity);
      const expected = snapshot.review.view.expected;
      if (expected === null) {
        throw new SplitDomainError('source-not-open', 409);
      }
      const outOfRange = input.slots.filter(seq => seq > expected);
      if (outOfRange.length > 0) {
        throw new SplitDomainError('slot-out-of-range', 400, { expected, slots: outOfRange });
      }
      const ineligible: { seq: number; reason: string }[] = [];
      for (const seq of input.slots) {
        if (!snapshot.uniqueAt(seq)) {
          ineligible.push({ seq, reason: this.#insufficientReason(snapshot.review, seq) });
        }
      }
      if (ineligible.length > 0) {
        throw new SplitDomainError('order-ineligible', 409, { slots: ineligible });
      }
      const impossibleV1 = input.version === 1
        ? input.slots.map(seq => snapshot.uniqueAt(seq)!).filter(sample => !isRepresentable(sample, 1))
        : [];
      if (impossibleV1.length > 0) {
        throw new SplitDomainError('precision-loss', 422, { sequences: impossibleV1.map(s => s.seq) });
      }

      const lotState = this.#lotState(ledger, identity);
      const claims = new Set<number>(Object.keys(lotState.allocations).map(Number));
      const heldBy = new Map<number, { orderId: string; status: OrderStatus }>();
      for (const seq of claims) {
        const allocation = lotState.allocations[String(seq)];
        if (allocation) {
          heldBy.set(seq, { orderId: allocation.orderId, status: 'confirmed' });
        }
      }
      for (const order of ledger.orders) {
        if (order.status === 'pending' && order.station === identity.station && order.lot === identity.lot) {
          for (const seq of order.slots) {
            if (!heldBy.has(seq)) {
              heldBy.set(seq, { orderId: order.id, status: 'pending' });
            }
          }
        }
      }
      const overlaps = input.slots
        .filter(seq => heldBy.has(seq))
        .map(seq => ({ seq, ...heldBy.get(seq)! }))
        .sort((a, b) => a.seq - b.seq);
      if (overlaps.length > 0) {
        throw new SplitDomainError('slot-conflict', 409, { overlaps });
      }

      const order: OrderRecord = {
        id: newOrderId(),
        requestId,
        recipient: input.recipient,
        station: input.station,
        lot: input.lot,
        slots: [...input.slots],
        version: input.version ?? 2,
        status: 'pending',
        createdAt: input.createdAt ?? nowIso(),
        confirmedAt: null,
        rejection: null,
        beltSha256: null,
        beltBytes: null,
        certificateKeyId: null,
      };
      ledger.orders.push(order);
      ledger.requestIds[requestId] = order.id;
      await this.store.saveLedger(ledger);
      return { order: cloneOrder(order), replay: false };
    });
  }

  async getOrder(id: string): Promise<OrderRecord> {
    return this.#run(async () => {
      const ledger = await this.store.loadLedger();
      const order = ledger.orders.find(item => item.id === id);
      if (!order) {
        throw new SplitDomainError('order-not-found', 404);
      }
      return cloneOrder(order);
    });
  }

  async listOrders(filter: {
    station?: string | undefined;
    lot?: string | undefined;
    status?: OrderStatus | undefined;
    limit?: number | undefined;
  } = {}): Promise<OrderRecord[]> {
    return this.#run(async () => {
      const ledger = await this.store.loadLedger();
      let items = ledger.orders.filter(order =>
        (filter.station === undefined || order.station === filter.station) &&
        (filter.lot === undefined || order.lot === filter.lot) &&
        (filter.status === undefined || order.status === filter.status));
      items = items.slice(-(filter.limit ?? 100)).reverse();
      return items.map(cloneOrder);
    });
  }

  /**
   * 确认配货。已确认订单的重试直接返回同一份持久化带字节，
   * 绝不会为同一槽位产生第二份可交付凭据。
   */
  async confirmOrder(id: string): Promise<{ order: OrderRecord; belt: Buffer }> {
    return this.#run(async () => {
      const ledger = await this.store.loadLedger();
      const order = ledger.orders.find(item => item.id === id);
      if (!order) {
        throw new SplitDomainError('order-not-found', 404);
      }
      if (order.status === 'confirmed') {
        const belt = await this.store.readBelt(order.id);
        const digest = createHash('sha256').update(belt).digest('hex');
        if (order.beltSha256 !== digest) {
          throw new SplitStoreError('belt-digest-mismatch');
        }
        return { order: cloneOrder(order), belt };
      }
      if (order.status === 'rejected') {
        throw new SplitDomainError('order-rejected', 409, order.rejection ?? undefined);
      }

      const identity: LotIdentity = { station: order.station, lot: order.lot };
      const snapshot = await this.#snapshot(identity);
      const expected = snapshot.review.view.expected;
      if (expected === null) {
        this.#reject(order, 'source-not-open');
        await this.store.saveLedger(ledger);
        throw new SplitDomainError('source-not-open', 409);
      }
      const stale: { seq: number; reason: string }[] = [];
      for (const seq of order.slots) {
        if (seq > expected || !snapshot.uniqueAt(seq)) {
          stale.push({ seq, reason: this.#insufficientReason(snapshot.review, seq) });
        }
      }
      if (stale.length > 0) {
        const details = { slots: stale };
        this.#reject(order, 'order-ineligible', details);
        await this.store.saveLedger(ledger);
        throw new SplitDomainError('order-ineligible', 409, details);
      }

      const lotState = this.#lotState(ledger, identity);
      const keys = await this.keys.ensure();
      let certificate: SignedCertificate;
      if (lotState.certificate && lotState.certBytesB64 && lotState.certSignatureB64) {
        const bytes = Buffer.from(lotState.certBytesB64, 'base64');
        certificate = {
          claims: lotState.certificate,
          bytes,
          signature: Buffer.from(lotState.certSignatureB64, 'base64'),
        };
        if (certificate.claims.keyId !== keys.keyId) {
          // 状态目录密钥与首笔证明不一致属于本地保管异常，不得静默换锚。
          throw new SplitStoreError('certificate-key-mismatch');
        }
      } else {
        // 首笔分装：只有整批封签当前可核验的已核验原批才能激活受信证明。
        const verified = snapshot.review.verified;
        if (!verified) {
          const details = { reason: snapshot.review.view.reason, status: snapshot.review.view.status };
          this.#reject(order, 'source-not-verified', details);
          await this.store.saveLedger(ledger);
          throw new SplitDomainError('source-not-verified', 409, details);
        }
        const leaves = verified.samples.map(sample => slotLeaf(sample));
        const root = merkleRoot(leaves);
        const claims: CertificateClaims = {
          format: 'orchard-split-cert/1',
          keyId: keys.keyId,
          station: identity.station,
          lot: identity.lot,
          plan: verified.open.plan,
          expected: verified.open.expected,
          sourceSeal: verified.seal.digest,
          root: root.toString('hex'),
          firstOrderId: order.id,
          createdAt: order.createdAt,
        };
        certificate = signCertificate(claims, keys.privateKey);
        lotState.certificate = claims;
        lotState.certBytesB64 = certificate.bytes.toString('base64');
        lotState.certSignatureB64 = certificate.signature.toString('base64');
        lotState.certifiedSamples = verified.samples.map(sample => ({ ...sample }));
        lotState.firstOrderId = order.id;
      }

      const bySeq = new Map<number, SampleRecord>();
      for (const sample of lotState.certifiedSamples) {
        bySeq.set(sample.seq, sample);
      }
      const selected: SampleRecord[] = [];
      const proofs: SlotProof[] = [];
      const committedLeaves = lotState.certifiedSamples.map(sample => slotLeaf(sample));
      for (const seq of order.slots) {
        const sample = bySeq.get(seq);
        if (!sample) {
          throw new SplitStoreError('certified-slot-missing');
        }
        selected.push(sample);
        proofs.push(merkleProof(committedLeaves, seq));
      }

      const declaration: SplitDeclaration = {
        format: 'orchard-split-decl/1',
        orderId: order.id,
        requestId: order.requestId,
        recipient: order.recipient,
        station: order.station,
        lot: order.lot,
        plan: certificate.claims.plan,
        sourceExpected: certificate.claims.expected,
        tapeVersion: order.version,
        slots: [...order.slots],
        createdAt: order.createdAt,
      };
      const belt = buildSplitBelt({ declaration, selected, certificate, proofs });
      const beltSha = createHash('sha256').update(belt).digest('hex');

      // 确定性再生时带文件可能已存在（重试）；内容一致则直接复用。
      try {
        const existing = await this.store.readBelt(order.id);
        if (createHash('sha256').update(existing).digest('hex') !== beltSha) {
          throw new SplitStoreError('belt-conflict');
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
          if (error instanceof SplitStoreError) throw error;
          throw error;
        }
        await this.store.putBelt(order.id, belt);
      }

      const confirmedAt = nowIso();
      order.status = 'confirmed';
      order.confirmedAt = confirmedAt;
      order.rejection = null;
      order.beltSha256 = beltSha;
      order.beltBytes = belt.length;
      order.certificateKeyId = certificate.claims.keyId;
      for (const seq of order.slots) {
        lotState.allocations[String(seq)] = {
          seq, orderId: order.id, recipient: order.recipient, beltSha256: beltSha, at: confirmedAt,
        };
      }
      await this.store.saveLedger(ledger);
      return { order: cloneOrder(order), belt };
    });
  }

  async getBelt(id: string): Promise<{ order: OrderRecord; belt: Buffer }> {
    const order = await this.getOrder(id);
    if (order.status !== 'confirmed') {
      throw new SplitDomainError('belt-not-ready', 409, { status: order.status });
    }
    const belt = await this.#run(() => this.store.readBelt(id));
    return { order, belt };
  }

  async verifyBelt(belt: Buffer): Promise<BeltVerification> {
    const keys = await this.keys.ensure();
    return verifySplitBelt(belt, [keys.publicKey]);
  }

  /** 回查源批：已分配 / 待确认预留 / 未分配 / 取证不足四段据实对账。 */
  async reconcile(identity: LotIdentity): Promise<Reconciliation> {
    return this.#run(async () => {
      const ledger = await this.store.loadLedger();
      const key = lotKey(identity);
      const lotState = ledger.lots[key] ?? null;
      let snapshot: SourceSnapshot | undefined;
      try {
        snapshot = await this.#snapshot(identity);
      } catch (error) {
        if (!(error instanceof SplitDomainError && error.code === 'split-lot-not-found')) {
          throw error;
        }
      }
      const review = snapshot?.review ?? null;
      const expected = review?.view.expected ?? lotState?.certificate?.expected ?? null;
      const conflictSet = new Set(review?.view.conflicts ?? []);
      const missingSet = expandRanges(review?.view.missing ?? []);

      const allocatedSeqs = new Set<number>(Object.keys(lotState?.allocations ?? {}).map(Number));
      const reservedByOrder = new Map<number, OrderRecord>();
      for (const order of ledger.orders) {
        if (order.status === 'pending' && order.station === identity.station && order.lot === identity.lot) {
          for (const seq of order.slots) {
            if (!allocatedSeqs.has(seq) && !reservedByOrder.has(seq)) {
              reservedByOrder.set(seq, order);
            }
          }
        }
      }

      const allocated: number[] = [];
      const reserved: number[] = [];
      const unallocated: number[] = [];
      const insufficient: number[] = [];
      const allocatedChanged: number[] = [];
      const pendingReport: Reconciliation['pending'] = [];
      const staleByOrder = new Map<string, number[]>();

      const upper = expected ?? Math.max(
        0,
        ...allocatedSeqs,
        ...[...reservedByOrder.keys()],
        ...conflictSet,
        ...missingSet,
      );
      for (let seq = 1; seq <= upper; seq++) {
        const currentSample = snapshot?.uniqueAt(seq);
        const evidenceOk = currentSample !== undefined && !conflictSet.has(seq) && !missingSet.has(seq);
        if (allocatedSeqs.has(seq)) {
          allocated.push(seq);
          if (!evidenceOk) {
            allocatedChanged.push(seq);
          }
          continue;
        }
        const pendingOrder = reservedByOrder.get(seq);
        if (pendingOrder) {
          reserved.push(seq);
          if (!evidenceOk) {
            const list = staleByOrder.get(pendingOrder.id) ?? [];
            list.push(seq);
            staleByOrder.set(pendingOrder.id, list);
          }
          continue;
        }
        if (evidenceOk) {
          unallocated.push(seq);
        } else {
          insufficient.push(seq);
        }
      }
      for (const order of ledger.orders) {
        if (order.status === 'pending' && order.station === identity.station && order.lot === identity.lot) {
          pendingReport.push({
            orderId: order.id,
            recipient: order.recipient,
            slots: [...order.slots],
            staleSlots: staleByOrder.get(order.id) ?? [],
          });
        }
      }

      return {
        station: identity.station,
        lot: identity.lot,
        expected,
        sourceStatus: review?.view.status ?? null,
        sourceDigest: review?.view.digest ?? lotState?.certificate?.sourceSeal ?? null,
        certificate: lotState?.certificate ? {
          keyId: lotState.certificate.keyId,
          root: lotState.certificate.root,
          sourceSeal: lotState.certificate.sourceSeal,
          firstOrderId: lotState.certificate.firstOrderId ?? '',
          createdAt: lotState.certificate.createdAt,
        } : null,
        counts: {
          allocated: allocated.length,
          reserved: reserved.length,
          unallocated: unallocated.length,
          insufficient: insufficient.length,
        },
        ranges: {
          allocated: missingRanges(allocated),
          reserved: missingRanges(reserved),
          unallocated: missingRanges(unallocated),
          insufficient: missingRanges(insufficient),
        },
        allocations: Object.values(lotState?.allocations ?? {}).sort((a, b) => a.seq - b.seq),
        pending: pendingReport,
        allocatedChanged: allocatedChanged.sort((a, b) => a - b),
        orders: ledger.orders
          .filter(order => order.station === identity.station && order.lot === identity.lot)
          .map(cloneOrder)
          .sort((a, b) => a.createdAt.localeCompare(b.createdAt)),
      };
    });
  }

  #insufficientReason(review: Review, seq: number): string {
    if (review.view.conflicts.includes(seq)) {
      return 'conflict';
    }
    if (review.view.missing.some(range => seq >= range.first && seq <= range.last)) {
      return 'missing';
    }
    return review.view.reason ?? 'evidence';
  }

  #reject(order: OrderRecord, code: string, details?: Record<string, unknown>): void {
    order.status = 'rejected';
    order.confirmedAt = nowIso();
    order.rejection = { code, details };
  }
}

function cloneOrder(order: OrderRecord): OrderRecord {
  return {
    ...order,
    slots: [...order.slots],
    rejection: order.rejection ? { code: order.rejection.code, details: order.rejection.details } : null,
  };
}
