import { createPublicKey } from 'node:crypto';
import { constants } from 'node:fs';
import { mkdir, open, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  generateStationKeys,
  loadPrivateKeyPem,
  loadPublicKeyPem,
  keyIdOf,
  type StationKeys,
} from './commitment.js';

/**
 * 包装站签名密钥的本地保管。私钥 PEM 以 0600 权限写入状态目录；
 * 公钥 PEM 可经受控渠道分发给收货方作为「预先可信」锚点。
 * 并发首次取用共享同一个生成/装载 Promise，避免重复建钥。
 */
export class StationKeyStore {
  readonly privatePath: string;
  readonly publicPath: string;
  #keys: StationKeys | undefined;
  #ensurePromise: Promise<StationKeys> | undefined;

  constructor(readonly directory: string) {
    this.privatePath = join(directory, 'station-ed25519.pem');
    this.publicPath = join(directory, 'station-ed25519.pub');
  }

  ensure(): Promise<StationKeys> {
    if (this.#keys) {
      return Promise.resolve(this.#keys);
    }
    if (!this.#ensurePromise) {
      this.#ensurePromise = this.#loadOrGenerate().then(keys => {
        this.#keys = keys;
        return keys;
      });
    }
    return this.#ensurePromise;
  }

  async #loadOrGenerate(): Promise<StationKeys> {
    await mkdir(this.directory, { mode: 0o700, recursive: true });
    try {
      const privatePem = await readFile(this.privatePath, 'utf8');
      const privateKey = loadPrivateKeyPem(privatePem);
      const publicPem = await readFile(this.publicPath, 'utf8').catch(() => undefined);
      let publicKey: ReturnType<typeof loadPublicKeyPem>;
      if (publicPem !== undefined) {
        publicKey = loadPublicKeyPem(publicPem);
      } else {
        publicKey = createPublicKey(privateKey);
        await this.#writePublic(publicKey);
      }
      return {
        keyId: keyIdOf(publicKey),
        privateKey,
        publicKey,
        privatePem,
        publicPem: publicKey.export({ type: 'spki', format: 'pem' }).toString('ascii'),
      };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw error;
      }
    }
    const generated = generateStationKeys();
    const handle = await open(this.privatePath, 'wx', 0o600);
    try {
      await handle.writeFile(generated.privatePem, 'ascii');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await this.#writePublic(generated.publicKey);
    await this.#syncDirectory();
    return generated;
  }

  /** 用外部指定的私钥 PEM（如站点工具 --key）装载，公钥从同目录 .pub 或私钥导出。 */
  async loadPrivate(privatePem: Buffer | string, publicPem?: Buffer | string): Promise<StationKeys> {
    const privateKey = loadPrivateKeyPem(privatePem);
    const publicKey = publicPem !== undefined ? loadPublicKeyPem(publicPem) : createPublicKey(privateKey);
    this.#keys = {
      keyId: keyIdOf(publicKey),
      privateKey,
      publicKey,
      privatePem: typeof privatePem === 'string' ? privatePem : privatePem.toString('ascii'),
      publicPem: publicKey.export({ type: 'spki', format: 'pem' }).toString('ascii'),
    };
    this.#ensurePromise = Promise.resolve(this.#keys);
    return this.#keys;
  }

  async publicPem(): Promise<string> {
    return (await this.ensure()).publicPem;
  }

  async #writePublic(publicKey: StationKeys['publicKey']): Promise<void> {
    const pem = publicKey.export({ type: 'spki', format: 'pem' });
    await writeFile(this.publicPath, pem, { mode: 0o644 });
  }

  async #syncDirectory(): Promise<void> {
    const handle = await open(this.directory, constants.O_RDONLY | constants.O_DIRECTORY);
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  }
}
