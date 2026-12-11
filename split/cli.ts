import { readFile } from 'node:fs/promises';
import { isAbsolute, resolve } from 'node:path';
import { MAX_UPLOAD_BYTES } from '../depot/receipts.js';
import { readBounded, writeNew } from '../station/files.js';
import { loadPublicKeyPem } from './commitment.js';
import { SPLIT_BELT_LIMIT, verifySplitBelt } from './belt.js';
import { SplitDomainError, SplitManager, SplitStoreError } from './store.js';
import { StationKeyStore } from './keys.js';
import { loadTapeSource } from './source-tape.js';

const MAX_ORDER_BYTES = 64 * 1024;
const MAX_BELT_FILE_BYTES = 1024 * 1024;
const DEFAULT_STATE = 'split-state';

export class StationCliError extends Error {
  constructor(
    readonly code: string,
    readonly details?: unknown,
    readonly position?: number,
  ) {
    super(code);
  }
}

type ParsedArgs = { positional: string[]; flags: Map<string, string> };

function parseArgs(args: string[]): ParsedArgs {
  const positional: string[] = [];
  const flags = new Map<string, string>();
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg.startsWith('--')) {
      const body = arg.slice(2);
      const eq = body.indexOf('=');
      if (eq >= 0) {
        flags.set(body.slice(0, eq), body.slice(eq + 1));
      } else {
        const next = args[i + 1];
        if (next === undefined || next.startsWith('--')) {
          flags.set(body, 'true');
        } else {
          flags.set(body, next);
          i++;
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function collectValues(args: string[], name: string): string[] {
  const values: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === `--${name}`) {
      const value = args[i + 1];
      if (value === undefined || value.startsWith('--')) {
        throw new StationCliError('missing-flag-value', { flag: name });
      }
      values.push(value);
      i++;
    } else if (arg.startsWith(`--${name}=`)) {
      values.push(arg.slice(name.length + 3));
    }
  }
  return values;
}

function stateDir(flags: Map<string, string>): string {
  return resolve(flags.get('state') ?? DEFAULT_STATE);
}

function emit(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

async function commandKeygen(args: string[]): Promise<void> {
  const { positional } = parseArgs(args);
  const directory = positional[0];
  if (!directory) {
    throw new StationCliError('usage', { usage: 'station keygen <state-dir>' });
  }
  const keys = await new StationKeyStore(resolve(directory)).ensure();
  emit({
    ok: true,
    keyId: keys.keyId,
    privateKeyPath: new StationKeyStore(resolve(directory)).privatePath,
    publicKeyPath: new StationKeyStore(resolve(directory)).publicPath,
  });
}

async function commandSplit(args: string[]): Promise<void> {
  const { positional, flags } = parseArgs(args);
  const [sourcePath, orderPath, outputPath] = positional;
  if (!sourcePath || !orderPath || !outputPath) {
    throw new StationCliError('usage', {
      usage: 'station split <source.tape> <order.json> <out.belt> [--state DIR] [--key PRIVATE.pem] [--pub PUBLIC.pem]',
    });
  }
  const state = stateDir(flags);
  const sourceBytes = await readBounded(sourcePath, MAX_UPLOAD_BYTES);
  const orderBytes = await readBounded(orderPath, MAX_ORDER_BYTES);
  let orderInput: unknown;
  try {
    orderInput = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(orderBytes)) as unknown;
  } catch {
    throw new StationCliError('order-json');
  }
  const tapeSource = loadTapeSource(sourceBytes);

  let manager: SplitManager;
  const keyPath = flags.get('key');
  if (keyPath) {
    const privatePem = (await readFile(resolve(keyPath), 'utf8'));
    const pubPath = flags.get('pub');
    const publicPem = pubPath ? await readFile(resolve(pubPath), 'utf8') : undefined;
    manager = await SplitManager.withPrivateKey(state, tapeSource.source, privatePem, publicPem);
  } else {
    manager = await SplitManager.open(state, tapeSource.source);
  }

  let created;
  try {
    created = await manager.createOrder(orderInput);
  } catch (error) {
    throw toCliError(error);
  }
  let confirmed;
  try {
    confirmed = await manager.confirmOrder(created.order.id);
  } catch (error) {
    throw toCliError(error);
  }
  const stationKeys = await manager.keys.ensure();
  const inspection = verifySplitBelt(confirmed.belt, [stationKeys.publicKey]);
  if (!inspection.attested || !inspection.commitmentAllOk) {
    throw new StationCliError('belt-self-check-failed', { inspection });
  }

  await writeNew(outputPath, confirmed.belt);
  emit({
    ok: true,
    replay: created.replay,
    orderId: confirmed.order.id,
    requestId: confirmed.order.requestId,
    recipient: confirmed.order.recipient,
    station: confirmed.order.station,
    lot: confirmed.order.lot,
    slots: confirmed.order.slots,
    tapeVersion: confirmed.order.version,
    bytes: confirmed.belt.length,
    beltSha256: confirmed.order.beltSha256,
    innerSealDigest: inspection.innerSealDigest,
    certificateKeyId: inspection.certificate.keyId,
    certificateRoot: inspection.certificate.root,
    attested: inspection.attested,
    slotChecks: inspection.slotChecks,
    sourceFrameCount: tapeSource.frameCount,
    sourceInvalidFrames: tapeSource.invalidFrames.length,
    invalidFrameCoordinates: tapeSource.invalidFrames,
    outputPath: isAbsolute(outputPath) ? outputPath : resolve(outputPath),
    sizeBudget: { limit: SPLIT_BELT_LIMIT, within: confirmed.belt.length <= SPLIT_BELT_LIMIT },
  });
}

async function commandSplitVerify(args: string[]): Promise<void> {
  const { positional, flags } = parseArgs(args);
  const beltPath = positional[0];
  if (!beltPath) {
    throw new StationCliError('usage', { usage: 'station split-verify <belt> [--trust PUBLIC.pem] [--state DIR]' });
  }
  const belt = await readBounded(beltPath, MAX_BELT_FILE_BYTES);
  const trustPaths = collectValues(args, 'trust');
  const trustedKeys = [];
  for (const trustPath of trustPaths) {
    trustedKeys.push(loadPublicKeyPem(await readFile(resolve(trustPath))));
  }
  if (trustedKeys.length === 0 && flags.has('state')) {
    const pubPath = joinPath(stateDir(flags), 'station-ed25519.pub');
    try {
      trustedKeys.push(loadPublicKeyPem(await readFile(pubPath)));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw error;
      }
    }
  }
  try {
    const result = verifySplitBelt(belt, trustedKeys);
    emit({ ...result, beltPath: isAbsolute(beltPath) ? beltPath : resolve(beltPath) });
  } catch (error) {
    throw toCliError(error);
  }
}

async function commandSplitReconcile(args: string[]): Promise<void> {
  const { positional, flags } = parseArgs(args);
  const sourcePath = positional[0];
  if (!sourcePath) {
    throw new StationCliError('usage', { usage: 'station split-reconcile <source.tape> [--state DIR] [--station S] [--lot L]' });
  }
  const sourceBytes = await readBounded(sourcePath, MAX_UPLOAD_BYTES);
  const loaded = loadTapeSource(sourceBytes);
  const station = flags.get('station') ?? loaded.identity?.station;
  const lot = flags.get('lot') ?? loaded.identity?.lot;
  if (!station || !lot) {
    throw new StationCliError('identity-required', { message: '无法从原带确定站点/批次，请用 --station 与 --lot 指定' });
  }
  const manager = await SplitManager.open(stateDir(flags), loaded.source);
  const report = await manager.reconcile({ station, lot });
  emit({ ...report, sourceInvalidFrames: loaded.invalidFrames });
}

function joinPath(directory: string, name: string): string {
  return resolve(directory, name);
}

function toCliError(error: unknown): StationCliError {
  if (error instanceof StationCliError) {
    return error;
  }
  if (error instanceof SplitDomainError) {
    return new StationCliError(error.code, error.details);
  }
  if (error instanceof SplitStoreError) {
    return new StationCliError(error.code);
  }
  if (error instanceof Error && 'code' in error && typeof (error as { code: unknown }).code === 'string' &&
      'position' in error) {
    const typed = error as Error & { code: string; position: number; details?: unknown };
    return new StationCliError(typed.code, typed.details, typed.position);
  }
  if (error instanceof Error) {
    return new StationCliError(error.message);
  }
  return new StationCliError('unknown-error');
}

export async function runSplitCommand(args: string[]): Promise<void> {
  const [subcommand, ...rest] = args;
  switch (subcommand) {
    case 'keygen':
      await commandKeygen(rest);
      return;
    case 'split':
      await commandSplit(rest);
      return;
    case 'split-verify':
      await commandSplitVerify(rest);
      return;
    case 'split-reconcile':
      await commandSplitReconcile(rest);
      return;
    default:
      throw new StationCliError('unknown-split-command', {
        command: subcommand,
        usage: ['station keygen <state-dir>',
          'station split <source.tape> <order.json> <out.belt> [--state DIR]',
          'station split-verify <belt> [--trust PUBLIC.pem]',
          'station split-reconcile <source.tape> [--state DIR]'].join('\n'),
      });
  }
}
