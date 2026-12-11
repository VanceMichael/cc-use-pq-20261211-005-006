import { MAX_UPLOAD_BYTES } from '../depot/receipts.js';
import { isVersion } from '../wire/record.js';
import { packManifest, readManifest, MAX_MANIFEST_BYTES } from './manifest.js';
import { readBounded, writeNew } from './files.js';
import { verifyTape } from './verify.js';
import { BELT_MAGIC, SplitBeltError } from '../split/belt.js';
import { SplitDomainError, SplitStoreError } from '../split/store.js';
import { runSplitCommand, StationCliError } from '../split/cli.js';

const USAGE = [
  '用法：',
  '  station pack manifest.json 输出文件.tape 1|2',
  '  station verify 已封签文件.tape',
  '  station keygen <状态目录>',
  '  station split <源批带.tape> <订单.json> <分装带.belt> [--state 目录] [--key 私钥.pem] [--pub 公钥.pem]',
  '  station split-verify <分装带.belt> [--trust 受信公钥.pem] [--state 目录]',
  '  station split-reconcile <源批带.tape> [--state 目录] [--station 站] [--lot 批]',
].join('\n');

async function main(args: string[]): Promise<void> {
  const [command, ...rest] = args;
  if (command === 'pack') {
    const [input, output, rawVersion] = rest;
    if (!input || !output || !rawVersion || rest.length !== 3) {
      throw new Error(USAGE);
    }
    const version = Number(rawVersion);
    if (!isVersion(version) || rawVersion !== String(version)) {
      throw new Error('协议版本应为 1 或 2');
    }
    const manifest = readManifest(await readBounded(input, MAX_MANIFEST_BYTES));
    const result = packManifest(manifest, version);
    await writeNew(output, result.tape);
    console.log(JSON.stringify({
      bytes: result.tape.length,
      count: result.seal.count,
      sealDigest: result.seal.digest,
      version,
    }));
    return;
  }
  if (command === 'verify') {
    const input = rest[0];
    if (!input || rest.length !== 1) {
      throw new Error(USAGE);
    }
    const bytes = await readBounded(input, MAX_UPLOAD_BYTES);
    // 旧命令同时识别新的分装带容器：无 --trust 时给出结构与承诺核对结果。
    if (bytes.subarray(0, BELT_MAGIC.length).equals(BELT_MAGIC)) {
      await runSplitCommand(['split-verify', input]);
      return;
    }
    console.log(JSON.stringify(verifyTape(bytes)));
    return;
  }
  if (command === 'keygen' || command === 'split' ||
      command === 'split-verify' || command === 'split-reconcile') {
    await runSplitCommand(args);
    return;
  }
  throw new Error(USAGE);
}

main(process.argv.slice(2)).catch(error => {
  if (error instanceof StationCliError) {
    const payload: Record<string, unknown> = { error: error.code };
    if (error.position !== undefined) {
      payload.position = error.position;
    }
    if (error.details !== undefined) {
      payload.details = error.details;
    }
    console.error(JSON.stringify(payload));
  } else if (error instanceof SplitBeltError) {
    console.error(JSON.stringify({ error: error.code, position: error.position, details: error.details }));
  } else if (error instanceof SplitDomainError) {
    console.error(JSON.stringify({ error: error.code, details: error.details }));
  } else if (error instanceof SplitStoreError) {
    console.error(JSON.stringify({ error: error.code }));
  } else {
    console.error(error instanceof Error ? error.message : String(error));
  }
  process.exitCode = 1;
});
