import { check } from '../contracts.mjs';
import { BenchImage, elfLimit } from './elf-image.mjs';
import { decodeCapture } from './frames.mjs';

export const supplementLimit = elfLimit;
const emptyMarker = Buffer.from([0]);

export function emptySupplementSlot() {
  return emptyMarker;
}

export function hasSupplement(slot) {
  return !(slot.length === 1 && slot[0] === 0);
}

export class SymbolSupplement {
  #debug;

  constructor(debugBytes, runtimeBytes, captureBytes) {
    check(Buffer.isBuffer(debugBytes) && debugBytes.length > 0 && debugBytes.length <= supplementLimit,
      'supplement-limit', '调试工件大小不合规');
    const runtime = new BenchImage(runtimeBytes);
    check(runtime.functionsCount() === 0, 'supplement-rejected',
      '现场运行映像仍带台架符号，无需符号补证；补证只适用于出厂剥离映像');
    const debug = new BenchImage(debugBytes);
    check(debug.functionsCount() > 0, 'supplement-rejected',
      '调试工件不含任何台架函数符号，无法补证');
    check(debug.buildId === runtime.buildId, 'supplement-build-mismatch',
      '调试工件的构建 ID 与现场运行映像不一致，同名不同构建的来件不能采信');
    const capture = decodeCapture(captureBytes);
    check(capture.build === debug.buildId, 'supplement-build-mismatch',
      '调试工件的构建 ID 与采集记录的构建不一致，不能用于本份采集');
    for (const fn of debug.describe().functions) {
      check(runtime.withinCode(BigInt(fn.begin)) && runtime.withinCode(BigInt(fn.end) - 1n),
        'supplement-rejected',
        `调试符号 ${fn.name} 的区间超出原始映像的可执行范围，不能证明现场执行地址`);
    }
    this.#debug = debug;
    this.buildId = debug.buildId;
    this.digest = debug.digest;
  }

  identify(pc, runtime) {
    if (runtime.identify(pc).state === 'resolved') {
      return null;
    }
    if (!runtime.withinCode(pc)) {
      return null;
    }
    const info = this.#debug.identify(pc);
    if (info.state !== 'resolved') {
      return null;
    }
    return { ...info, provenance: 'supplemented', artifact: this.reference() };
  }

  reference() {
    return {
      build: this.#debug.buildId,
      digest: this.#debug.digest,
      functions: this.#debug.functionsCount()
    };
  }
}

export function loadSupplement(slot, runtimeBytes, captureBytes) {
  if (!hasSupplement(slot)) {
    return null;
  }
  return new SymbolSupplement(slot, runtimeBytes, captureBytes);
}
