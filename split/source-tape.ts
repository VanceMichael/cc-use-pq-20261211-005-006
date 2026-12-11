import { Lots, type Review } from '../grading/lots.js';
import { TapeDecoder, type FrameOutcome } from '../wire/framing.js';
import type { LotIdentity, SampleRecord } from '../wire/record.js';
import type { SourceReader, SourceSnapshot } from './store.js';

export type TapeSourceResult = {
  source: TapeSource;
  invalidFrames: { start: number; end: number; code: string }[];
  frameCount: number;
  identity: LotIdentity | null;
};

/**
 * 从原批字节带构造源证据视图。与 HTTP 入库一样容错：夹带的坏帧只登记为
 * 无效区间，不产生槽位；只要有效记录仍构成完整且封签相符的批次，
 * SplitManager 就可以在首笔分装时激活证明。
 */
export class TapeSource implements SourceReader {
  readonly #lots = new Lots();
  readonly invalidFrames: { start: number; end: number; code: string }[] = [];
  frameCount = 0;
  identity: LotIdentity | null = null;

  constructor(tape: Buffer) {
    const scanner = new TapeDecoder();
    for (const frame of scanner.write(tape)) {
      this.#consume(frame);
    }
    const tail = scanner.finish();
    if (tail) {
      this.#consume(tail);
    }
  }

  #consume(frame: FrameOutcome): void {
    if (frame.status === 'invalid') {
      this.invalidFrames.push({ start: frame.start, end: frame.end, code: frame.code });
      return;
    }
    this.frameCount++;
    if (!this.identity) {
      this.identity = { station: frame.record.station, lot: frame.record.lot };
    }
    this.#lots.add(frame.record, {
      receipt: 'source-tape',
      version: frame.version,
      start: frame.start,
      end: frame.end,
    });
  }

  snapshot(identity: LotIdentity): SourceSnapshot | undefined {
    const review: Review | undefined = this.#lots.review(identity);
    if (!review) {
      return undefined;
    }
    return {
      review,
      uniqueAt: (seq: number): SampleRecord | undefined => this.#lots.uniqueSample(identity, seq),
    };
  }
}

export function loadTapeSource(tape: Buffer): TapeSourceResult {
  const source = new TapeSource(tape);
  return {
    source,
    invalidFrames: source.invalidFrames,
    frameCount: source.frameCount,
    identity: source.identity,
  };
}
