import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';
import { MAX_SAMPLES, type Plan, type SampleRecord } from '../wire/record.js';

/**
 * 分装承诺的密码学核心。
 *
 * 同一源批只在首笔确认分装时生成一份「分装证明」(lot certificate)：
 * 它由包装站的 Ed25519 私钥签名，承诺源身份、源批计划/槽数、原批封签摘要，
 * 以及覆盖全部源槽位测量的 Merkle 根。之后每张分装带都内嵌同一份证明，
 * 收货方用预先可信的包装站公钥验签，并用紧凑 Merkle 证明核对本件槽位。
 */

export const SPLIT_CERT_FORMAT = 'orchard-split-cert/1';
export const SPLIT_CERT_DOMAIN = 'orchard-split-cert/1\n';
export const MERKLE_CAPACITY = MAX_SAMPLES; // 2048 = 2^11
export const MERKLE_DEPTH = 11;

export class SplitCryptoError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

export type StationKeys = {
  keyId: string;
  privateKey: KeyObject;
  publicKey: KeyObject;
  privatePem: string;
  publicPem: string;
};

export function keyIdOf(publicKey: KeyObject): string {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex').slice(0, 16);
}

export function generateStationKeys(): StationKeys {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString('ascii');
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString('ascii');
  return { keyId: keyIdOf(publicKey), privateKey, publicKey, privatePem, publicPem };
}

export function loadPrivateKeyPem(pem: Buffer | string): KeyObject {
  try {
    return createPrivateKey(pem);
  } catch {
    throw new SplitCryptoError('bad-private-key');
  }
}

export function loadPublicKeyPem(pem: Buffer | string): KeyObject {
  try {
    return createPublicKey(pem);
  } catch {
    throw new SplitCryptoError('bad-public-key');
  }
}

/** 证明的规范化字节：固定字段顺序的 UTF-8 JSON，签名覆盖这些字节。 */
export type CertificateClaims = {
  format: typeof SPLIT_CERT_FORMAT;
  keyId: string;
  station: string;
  lot: string;
  plan: Plan;
  expected: number;
  sourceSeal: string;
  root: string;
  firstOrderId: string;
  createdAt: string;
};

export type SignedCertificate = {
  claims: CertificateClaims;
  /** 被签名的规范化证明字节（容器 CERT 段）。 */
  bytes: Buffer;
  /** Ed25519 签名，64 字节（容器 SIGNATURE 段）。 */
  signature: Buffer;
};

export function certificateBytes(claims: CertificateClaims): Buffer {
  return Buffer.from(JSON.stringify(claims), 'utf8');
}

export function signCertificate(claims: CertificateClaims, privateKey: KeyObject): SignedCertificate {
  const bytes = certificateBytes(claims);
  const signature = sign(null, Buffer.concat([Buffer.from(SPLIT_CERT_DOMAIN, 'ascii'), bytes]), privateKey);
  if (signature.length !== 64) {
    throw new SplitCryptoError('signature-length');
  }
  return { claims, bytes, signature };
}

export function parseCertificateBytes(bytes: Buffer): CertificateClaims {
  let value: unknown;
  try {
    value = JSON.parse(bytes.toString('utf8')) as unknown;
  } catch {
    throw new SplitCryptoError('certificate-json');
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new SplitCryptoError('certificate-schema');
  }
  const c = value as Record<string, unknown>;
  const required: (keyof CertificateClaims)[] = [
    'format', 'keyId', 'station', 'lot', 'plan', 'expected',
    'sourceSeal', 'root', 'firstOrderId', 'createdAt',
  ];
  for (const field of required) {
    if (c[field] === undefined) {
      throw new SplitCryptoError('certificate-schema');
    }
  }
  if (c.format !== SPLIT_CERT_FORMAT || c.plan !== 'fresh' && c.plan !== 'processing') {
    throw new SplitCryptoError('certificate-schema');
  }
  if (typeof c.station !== 'string' || typeof c.lot !== 'string' ||
      typeof c.keyId !== 'string' || typeof c.firstOrderId !== 'string' ||
      typeof c.createdAt !== 'string' || typeof c.sourceSeal !== 'string' ||
      typeof c.root !== 'string') {
    throw new SplitCryptoError('certificate-schema');
  }
  if (typeof c.expected !== 'number' || !Number.isSafeInteger(c.expected) ||
      c.expected < 1 || c.expected > MAX_SAMPLES) {
    throw new SplitCryptoError('certificate-schema');
  }
  if (!/^[0-9a-f]{64}$/.test(c.sourceSeal as string) || !/^[0-9a-f]{64}$/.test(c.root as string) ||
      !/^[0-9a-f]{16}$/.test(c.keyId as string)) {
    throw new SplitCryptoError('certificate-schema');
  }
  return value as CertificateClaims;
}

/** 用某个受信公钥核对证明签名；任一受信键通过即可。 */
export function verifyCertificate(
  cert: SignedCertificate | { bytes: Buffer; signature: Buffer },
  trustedKeys: readonly KeyObject[],
): KeyObject | undefined {
  const message = Buffer.concat([Buffer.from(SPLIT_CERT_DOMAIN, 'ascii'), cert.bytes]);
  for (const key of trustedKeys) {
    try {
      if (verify(null, message, key, cert.signature)) {
        return key;
      }
    } catch {
      // 非 Ed25519 公钥等情况按不匹配处理。
    }
  }
  return undefined;
}

// ---- Merkle 承诺 ---------------------------------------------------------

export function slotLeaf(sample: Pick<SampleRecord, 'seq' | 'massMg' | 'sugarMilli' | 'color'>): Buffer {
  const line = `${sample.seq}:${sample.massMg}:${sample.sugarMilli}:${sample.color}`;
  return createHash('sha256')
    .update(`orchard-split-leaf/1\n${line}\n`, 'ascii')
    .digest();
}

function padLeaf(): Buffer {
  return createHash('sha256').update('orchard-split-pad-leaf/1', 'ascii').digest();
}

function hashPair(left: Buffer, right: Buffer): Buffer {
  return createHash('sha256').update(Buffer.concat([left, right])).digest();
}

/** 把槽位叶子补齐到 2048 并计算固定 11 层 Merkle 根。 */
export function merkleRoot(leaves: readonly Buffer[]): Buffer {
  if (leaves.length === 0 || leaves.length > MERKLE_CAPACITY) {
    throw new SplitCryptoError('merkle-width');
  }
  const level: Buffer[] = leaves.map(leaf => Buffer.from(leaf));
  const pad = padLeaf();
  while (level.length < MERKLE_CAPACITY) {
    level.push(Buffer.from(pad));
  }
  while (level.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1];
      if (!left || !right) {
        throw new SplitCryptoError('merkle-tree');
      }
      next.push(hashPair(left, right));
    }
    level.length = 0;
    level.push(...next);
  }
  const root = level[0];
  if (!root) {
    throw new SplitCryptoError('merkle-tree');
  }
  return root;
}

export type SlotProof = { seq: number; index: number; siblings: Buffer[] };

/** 为原始槽位号（1 起）生成固定深度包含证明。 */
export function merkleProof(leaves: readonly Buffer[], seq: number): SlotProof {
  if (!Number.isInteger(seq) || seq < 1 || seq > leaves.length) {
    throw new SplitCryptoError('proof-seq');
  }
  const level: Buffer[] = leaves.map(leaf => Buffer.from(leaf));
  const pad = padLeaf();
  while (level.length < MERKLE_CAPACITY) {
    level.push(Buffer.from(pad));
  }
  let index = seq - 1;
  const siblings: Buffer[] = [];
  for (let depth = 0; depth < MERKLE_DEPTH; depth++) {
    const siblingIndex = index ^ 1;
    const sibling = level[siblingIndex];
    if (!sibling) {
      throw new SplitCryptoError('merkle-proof');
    }
    siblings.push(Buffer.from(sibling));
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1];
      if (!left || !right) {
        throw new SplitCryptoError('merkle-tree');
      }
      next.push(hashPair(left, right));
    }
    level.length = 0;
    level.push(...next);
    index >>= 1;
  }
  return { seq, index: seq - 1, siblings };
}

export function checkMerkleProof(leaf: Buffer, proof: SlotProof, root: Buffer): boolean {
  if (proof.siblings.length !== MERKLE_DEPTH) {
    return false;
  }
  let node = leaf;
  let index = proof.index;
  for (const sibling of proof.siblings) {
    node = (index & 1) === 1 ? hashPair(sibling, node) : hashPair(node, sibling);
    index >>= 1;
  }
  return node.equals(root);
}

/** PROOFS 段的紧凑二进制编码：u16 条数，每条 u16 槽号 + u8 深度 + 兄弟哈希。 */
export function encodeProofs(proofs: readonly SlotProof[]): Buffer {
  const body = Buffer.alloc(2 + proofs.reduce((sum, p) => sum + 2 + 1 + p.siblings.length * 32, 0));
  let offset = 0;
  body.writeUInt16BE(proofs.length, offset);
  offset += 2;
  for (const proof of proofs) {
    body.writeUInt16BE(proof.seq, offset);
    offset += 2;
    body.writeUInt8(proof.siblings.length, offset);
    offset += 1;
    for (const sibling of proof.siblings) {
      if (sibling.length !== 32) {
        throw new SplitCryptoError('proof-hash-length');
      }
      sibling.copy(body, offset);
      offset += 32;
    }
  }
  return body.subarray(0, offset);
}

export function decodeProofs(bytes: Buffer): SlotProof[] {
  if (bytes.length < 2) {
    throw new SplitCryptoError('proofs-truncated');
  }
  const count = bytes.readUInt16BE(0);
  let offset = 2;
  const proofs: SlotProof[] = [];
  for (let i = 0; i < count; i++) {
    if (offset + 3 > bytes.length) {
      throw new SplitCryptoError('proofs-truncated');
    }
    const seq = bytes.readUInt16BE(offset);
    offset += 2;
    const depth = bytes.readUInt8(offset);
    offset += 1;
    if (depth !== MERKLE_DEPTH || offset + depth * 32 > bytes.length) {
      throw new SplitCryptoError('proofs-truncated');
    }
    const siblings: Buffer[] = [];
    for (let d = 0; d < depth; d++) {
      siblings.push(Buffer.from(bytes.subarray(offset, offset + 32)));
      offset += 32;
    }
    proofs.push({ seq, index: seq - 1, siblings });
  }
  if (offset !== bytes.length) {
    throw new SplitCryptoError('proofs-trailing');
  }
  return proofs;
}
