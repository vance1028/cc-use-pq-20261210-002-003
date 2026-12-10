import { check, hex, jsonBytes, sha256, stable } from '../contracts.mjs';
import { decodeCapture, captureLimits } from '../capture/frames.mjs';
import { elfLimit } from '../capture/elf-image.mjs';
import {
  emptySupplementSlot, hasSupplement, loadSupplement, supplementLimit
} from '../capture/supplement.mjs';
import { TrialPlan } from '../trial/plan.mjs';
import { comparePair } from './paired-trial.mjs';

const headerTag = Buffer.from('LPR1');
const trailerSize = 32;
export const planLimit = 256 * 1024;
const reportLimit = 52 * 1024 * 1024;
const v1Names = ['plan', 'baselineCapture', 'baselineElf', 'candidateCapture', 'candidateElf', 'report'];
const v2Names = [...v1Names.slice(0, -1), 'baselineDebug', 'candidateDebug', 'report'];
const v1Caps = [planLimit, captureLimits.bytes, elfLimit, captureLimits.bytes, elfLimit, reportLimit];
const v2Caps = [planLimit, captureLimits.bytes, elfLimit, captureLimits.bytes, elfLimit,
  supplementLimit, supplementLimit, reportLimit];
const versions = new Map([
  [1, { names: v1Names, caps: v1Caps }],
  [2, { names: v2Names, caps: v2Caps }]
]);

function headerSizeFor(names) {
  return 8 + names.length * 4;
}

export const proofLimit = Math.max(
  headerSizeFor(v1Names) + trailerSize + v1Caps.reduce((a, b) => a + b),
  headerSizeFor(v2Names) + trailerSize + v2Caps.reduce((a, b) => a + b)
);

function digestCheck(bytes, expected) {
  if (expected !== undefined) {
    hex(expected, 64, '独立保存的证据摘要');
    check(sha256(bytes) === expected, 'proof-mismatch', '文件与独立保存的证据摘要不一致');
  }
}

function encodeProof(parts) {
  const debugPresent = hasSupplement(parts.baselineDebug) || hasSupplement(parts.candidateDebug);
  const version = debugPresent ? 2 : 1;
  const { names, caps } = versions.get(version);
  const headerSize = headerSizeFor(names);
  const header = Buffer.alloc(headerSize);
  headerTag.copy(header);
  header.writeUInt16LE(version, 4);
  header.writeUInt16LE(names.length, 6);
  const payload = names.map((name, index) => {
    const bytes = parts[name];
    check(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= caps[index], 'proof-limit',
      `档案字段 ${name} 超过大小上限`);
    header.writeUInt32LE(bytes.length, 8 + index * 4);
    return bytes;
  });
  const body = Buffer.concat([header, ...payload]);
  return Buffer.concat([body, Buffer.from(sha256(body), 'hex')]);
}

function decodeProof(bytes) {
  check(Buffer.isBuffer(bytes) && bytes.length > 8 + trailerSize && bytes.length <= proofLimit,
    'invalid-proof', '档案文件大小无效');
  check(bytes.subarray(0, 4).equals(headerTag), 'invalid-proof', '档案格式未知');
  const version = bytes.readUInt16LE(4);
  const spec = versions.get(version);
  check(spec && bytes.readUInt16LE(6) === spec.names.length, 'invalid-proof', '档案版本或字段数未知');
  const { names, caps } = spec;
  const headerSize = headerSizeFor(names);
  check(bytes.length > headerSize + trailerSize, 'invalid-proof', '档案文件大小无效');
  const stop = bytes.length - trailerSize;
  check(sha256(bytes.subarray(0, stop)) === bytes.toString('hex', stop),
    'invalid-proof', '档案内部摘要不符');
  let begin = headerSize;
  const file = { version };
  for (const [index, name] of names.entries()) {
    const size = bytes.readUInt32LE(8 + index * 4);
    check(size > 0 && size <= caps[index] && begin + size <= stop,
      'invalid-proof', `档案字段 ${name} 的长度无效`);
    file[name] = bytes.subarray(begin, begin + size);
    begin += size;
  }
  check(begin === stop, 'invalid-proof', '档案含多余数据');
  if (version === 1) {
    file.baselineDebug = emptySupplementSlot();
    file.candidateDebug = emptySupplementSlot();
  }
  return file;
}

function supplementsFor(parts) {
  return {
    baseline: loadSupplement(parts.baselineDebug, parts.baselineElf, parts.baselineCapture),
    candidate: loadSupplement(parts.candidateDebug, parts.candidateElf, parts.candidateCapture)
  };
}

function runPair(parts) {
  return comparePair(jsonBytes(parts.plan, '试验计划'), parts.baselineCapture,
    parts.baselineElf, parts.candidateCapture, parts.candidateElf, supplementsFor(parts));
}

export function produceProof(planInput, baselineCapture, baselineElf, candidateCapture, candidateElf) {
  const plan = new TrialPlan(planInput);
  const parts = {
    plan: Buffer.from(stable(plan.snapshot())),
    baselineCapture, baselineElf, candidateCapture, candidateElf,
    baselineDebug: emptySupplementSlot(),
    candidateDebug: emptySupplementSlot()
  };
  const report = runPair(parts);
  const bytes = encodeProof({ ...parts, report: Buffer.from(stable(report)) });
  return { bytes, digest: sha256(bytes), report };
}

export function supplementProof(bytes, side, debugBytes, expectedDigest) {
  digestCheck(bytes, expectedDigest);
  check(side === 'baseline' || side === 'candidate', 'usage', '请选择 baseline 或 candidate');
  const parts = decodeProof(bytes);
  const slotName = `${side}Debug`;
  const imageName = `${side}Elf`;
  const captureName = `${side}Capture`;
  if (hasSupplement(parts[slotName])) {
    check(parts[slotName].equals(debugBytes), 'supplement-conflict',
      '该侧已登记另一份调试工件，补证来源只可追加同一工件，不能替换');
  }
  const supplement = loadSupplement(debugBytes, parts[imageName], parts[captureName]);
  check(supplement !== null, 'supplement-rejected', '调试工件未通过构建与地址核对');
  parts[slotName] = debugBytes;
  const report = runPair(parts);
  const output = encodeProof({ ...parts, report: Buffer.from(stable(report)) });
  return { bytes: output, digest: sha256(output), report };
}

export function replayProof(bytes, expectedDigest) {
  digestCheck(bytes, expectedDigest);
  const parts = decodeProof(bytes);
  const freshlyComputed = runPair(parts);
  check(Buffer.from(stable(freshlyComputed)).equals(parts.report),
    'proof-report-mismatch', '档案保存的判定与独立重放不一致');
  return { digest: sha256(bytes), report: freshlyComputed };
}

export function inspectProof(bytes, expectedDigest) {
  digestCheck(bytes, expectedDigest);
  const parts = decodeProof(bytes);
  const describeDebug = (slot, imageBytes, captureBytes) => {
    const supplement = loadSupplement(slot, imageBytes, captureBytes);
    return supplement ? supplement.reference() : null;
  };
  return {
    version: parts.version,
    digest: sha256(bytes),
    plan: sha256(parts.plan),
    baseline: {
      build: decodeCapture(parts.baselineCapture).build,
      capture: sha256(parts.baselineCapture),
      elf: sha256(parts.baselineElf),
      debug: describeDebug(parts.baselineDebug, parts.baselineElf, parts.baselineCapture)
    },
    candidate: {
      build: decodeCapture(parts.candidateCapture).build,
      capture: sha256(parts.candidateCapture),
      elf: sha256(parts.candidateElf),
      debug: describeDebug(parts.candidateDebug, parts.candidateElf, parts.candidateCapture)
    }
  };
}
