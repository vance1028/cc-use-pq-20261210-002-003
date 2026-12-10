import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { BenchImage } from '../capture/elf-image.mjs';
import { encodeCapture } from '../capture/frames.mjs';
import { SymbolSupplement, hasSupplement } from '../capture/supplement.mjs';
import { inspectProof, produceProof, proofLimit, replayProof, supplementProof } from '../vault/proof.mjs';
import { sha256 } from '../contracts.mjs';
import { cli, compile, plan, sample } from '../fixtures/bench-fixture.mjs';

let dir;
let full;
let other;
let stripped;
let partial;
let packet;
const entry = fileURLToPath(new URL('../bin/lockscope.mjs', import.meta.url));

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'supplement-native-'));
  full = compile(dir, 0);
  other = compile(dir, 5);
  const strippedPath = join(dir, 'stripped.elf');
  spawnSync('objcopy', ['--strip-all', full.file, strippedPath], { stdio: 'inherit' });
  stripped = { file: strippedPath, bytes: readFileSync(strippedPath) };
  const partialPath = join(dir, 'partial.elf');
  spawnSync('objcopy', [
    '--strip-symbol=ls_settle', '--strip-symbol=ls_finish', '--strip-symbol=ls_cancel',
    full.file, partialPath
  ], { stdio: 'inherit' });
  partial = { file: partialPath, bytes: readFileSync(partialPath) };
  packet = sample(full).packet;
});

after(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function strippedProof() {
  return produceProof(plan, packet, stripped.bytes, packet, stripped.bytes);
}

test('剥离映像保留同一构建 ID 但无台架符号，补证工件必须同构建且落在可执行范围', () => {
  const strippedImage = new BenchImage(stripped.bytes);
  assert.equal(strippedImage.buildId, full.image.buildId);
  assert.equal(strippedImage.functionsCount(), 0);
  assert.notEqual(sha256(stripped.bytes), sha256(full.bytes));
  const supplement = new SymbolSupplement(full.bytes, stripped.bytes, packet);
  assert.equal(supplement.buildId, full.image.buildId);
  assert.equal(supplement.reference().functions, 4);
  const drive = sample(full).records.find(row => row.type === 'drive');
  const attested = supplement.identify(drive.pc, strippedImage);
  assert.equal(attested.state, 'resolved');
  assert.equal(attested.name, 'ls_drive');
  assert.equal(attested.provenance, 'supplemented');
  assert.equal(attested.artifact.digest, sha256(full.bytes));
  // 可执行段之外的地址不借调试符号解释
  assert.equal(supplement.identify(0n, strippedImage), null);
});

test('同名但不同构建的来件即使带符号也拒绝采信', () => {
  assert.notEqual(other.image.buildId, full.image.buildId);
  assert.throws(
    () => new SymbolSupplement(other.bytes, stripped.bytes, packet),
    { code: 'supplement-build-mismatch' }
  );
});

test('现场映像仍带符号、工件无符号或工件区间越界均不予受理', () => {
  assert.throws(
    () => new SymbolSupplement(full.bytes, full.bytes, packet),
    { code: 'supplement-rejected' }
  );
  assert.throws(
    () => new SymbolSupplement(stripped.bytes, stripped.bytes, packet),
    { code: 'supplement-rejected' }
  );
  // 采集属于另一构建时拒绝
  const foreign = encodeCapture(other.image.buildId, plan.tickHz, sample(other).records);
  assert.throws(
    () => new SymbolSupplement(full.bytes, stripped.bytes, foreign),
    { code: 'supplement-build-mismatch' }
  );
});

test('完整补证让剥离映像下待核的阶段重新获得比较资格', () => {
  const before = strippedProof();
  assert.equal(before.report.version, 1);
  assert.deepEqual(before.report.decision.counts, { equivalent: 0, different: 0, inconclusive: 2 });
  const once = supplementProof(before.bytes, 'candidate', full.bytes, before.digest);
  assert.equal(once.report.version, 2);
  // 仅一侧补证，另一侧仍待核
  assert.equal(once.report.decision.verdict, 'inconclusive');
  const twice = supplementProof(once.bytes, 'baseline', full.bytes, once.digest);
  assert.equal(twice.report.decision.verdict, 'equivalent');
  assert.deepEqual(twice.report.decision.counts, { equivalent: 2, different: 0, inconclusive: 0 });
  const replayed = replayProof(twice.bytes, twice.digest).report;
  assert.deepEqual(replayed, twice.report);
  for (const side of ['baseline', 'candidate']) {
    const attestations = twice.report[side].cycles[0].attestations;
    assert.ok(attestations.every(row => row.provenance === 'supplemented' && row.usable));
    assert.ok(attestations.every(row => row.artifact.digest === sha256(full.bytes)));
  }
});

test('部分覆盖的工件只恢复它解释得了的地址，其余周期继续待核', () => {
  const before = strippedProof();
  const after = supplementProof(before.bytes, 'candidate', partial.bytes, before.digest);
  const cycle = after.report.candidate.cycles[0];
  const drive = cycle.attestations.find(row => row.stage === 'drive');
  assert.equal(drive.provenance, 'supplemented');
  assert.equal(drive.symbol, 'ls_drive');
  assert.equal(drive.usable, true);
  const stillPending = cycle.attestations.filter(row => row.provenance === 'unresolved');
  assert.deepEqual(stillPending.map(row => row.stage), ['settle', 'finish']);
  assert.ok(stillPending.every(row => row.usable === false && row.blockedBy === 'unresolved-symbol'));
  assert.equal(after.report.decision.cycles[0].verdict, 'inconclusive');
  assert.equal(after.report.candidate.supplement.functions, 1);
  assert.equal(after.report.baseline.supplement, null);
  assert.equal(after.report.baseline.cycles[0].attestations, undefined);
});

test('补齐地址不会让因丢失仍待核的周期变成成功', () => {
  const lossPacket = sample(full, 'loss').packet;
  const initial = produceProof(plan, lossPacket, stripped.bytes, lossPacket, stripped.bytes);
  assert.ok(initial.report.candidate.cycles[0].issues.some(row => row.reason === 'source-loss'));
  const attested = supplementProof(initial.bytes, 'candidate', full.bytes, initial.digest);
  const cycle = attested.report.candidate.cycles[0];
  assert.equal(cycle.state, 'uncertain');
  assert.ok(cycle.issues.some(row => row.reason === 'source-loss'));
  assert.equal(attested.report.decision.cycles[0].verdict, 'inconclusive');
  // 补证来源仍如实登记，丢失与补证是两类独立事实
  assert.ok(cycle.attestations.every(row => row.provenance === 'supplemented'));
});

test('校时失效的反馈即使符号补齐也不可用于判定', () => {
  const unsynced = sample(full, 'unsynced').packet;
  const initial = produceProof(plan, unsynced, stripped.bytes, unsynced, stripped.bytes);
  const attested = supplementProof(initial.bytes, 'candidate', full.bytes, initial.digest);
  const cycle = attested.report.candidate.cycles[0];
  assert.ok(cycle.attestations.every(row => row.provenance === 'supplemented'));
  assert.ok(cycle.attestations.every(row => row.usable === false && row.blockedBy === 'unbracketed'));
  assert.ok(cycle.attestations.every(row => row.atNs === null));
  assert.equal(cycle.state, 'uncertain');
});

test('档案保留剥离版运行映像，调试工件单独入档且可独立核对', () => {
  const initial = strippedProof();
  const attested = supplementProof(initial.bytes, 'candidate', full.bytes, initial.digest);
  const manifest = inspectProof(attested.bytes, attested.digest);
  assert.equal(manifest.version, 2);
  // 运行映像摘要仍是剥离版，没有被带符号文件替换
  assert.equal(manifest.candidate.elf, sha256(stripped.bytes));
  assert.equal(manifest.candidate.debug.digest, sha256(full.bytes));
  assert.equal(manifest.candidate.debug.build, full.image.buildId);
  assert.equal(manifest.baseline.debug, null);
  assert.notEqual(manifest.candidate.elf, manifest.candidate.debug.digest);
});

test('重放独立核对每项归属，替换档案内运行映像无法证明现场运行内容', () => {
  const initial = strippedProof();
  const attested = supplementProof(initial.bytes, 'candidate', full.bytes, initial.digest);
  // 手工构造把剥离运行映像换成带符号文件的 v2 容器并伪造内部摘要
  const version = attested.bytes.readUInt16LE(4);
  assert.equal(version, 2);
  const index = attested.bytes.indexOf(stripped.bytes);
  assert.notEqual(index, -1);
  const bodyLength = attested.bytes.length - 32;
  const swapped = Buffer.concat([
    attested.bytes.subarray(0, index), full.bytes,
    attested.bytes.subarray(index + stripped.bytes.length, bodyLength)
  ]);
  const forged = Buffer.concat([swapped, Buffer.from(sha256(swapped), 'hex')]);
  assert.throws(() => replayProof(forged), { code: 'invalid-proof' });
  // 即便摘要通过，带符号运行映像上的补证受理也会拒绝
  assert.throws(
    () => supplementProof(
      produceProof(plan, packet, full.bytes, packet, full.bytes).bytes,
      'candidate', full.bytes),
    { code: 'supplement-rejected' }
  );
});

test('同一工件重复提交幂等，不同工件冲突且不覆盖原档案', () => {
  const initial = strippedProof();
  const first = supplementProof(initial.bytes, 'candidate', partial.bytes, initial.digest);
  const again = supplementProof(first.bytes, 'candidate', partial.bytes, first.digest);
  assert.ok(again.bytes.equals(first.bytes));
  assert.throws(
    () => supplementProof(first.bytes, 'candidate', full.bytes, first.digest),
    { code: 'supplement-conflict' }
  );
  assert.throws(
    () => supplementProof(first.bytes, 'wrong-side', full.bytes, first.digest),
    { code: 'usage' }
  );
  assert.equal(hasSupplement(Buffer.from([0])), false);
});

test('CLI 办理补证后 verify、manifest、summary、explain 与 window 全链路一致', () => {
  const directory = join(dir, 'cli');
  mkdirSync(directory);
  const config = join(directory, 'plan.json');
  const ledger = join(directory, 'base.ltx');
  const candidateCapture = join(directory, 'candidate.ltx');
  writeFileSync(config, JSON.stringify(plan));
  writeFileSync(ledger, packet);
  writeFileSync(candidateCapture, packet);
  const baseOut = join(directory, 'base.lockproof');
  const base = cli('compare', config, ledger, stripped.file, candidateCapture, stripped.file, baseOut);
  assert.equal(base.decision.verdict, 'inconclusive');
  const suppOut = join(directory, 'supp.lockproof');
  const supp = cli('supplement', baseOut, base.digest, 'candidate', partial.file, suppOut);
  assert.equal(supp.state, 'created');
  assert.equal(supp.debug.digest, sha256(partial.bytes));
  const verified = cli('verify', suppOut, supp.digest);
  assert.equal(verified.verified, true);
  const manifest = cli('manifest', suppOut, supp.digest);
  assert.equal(manifest.version, 2);
  assert.equal(manifest.candidate.elf, sha256(stripped.bytes));
  assert.equal(manifest.candidate.debug.digest, sha256(partial.bytes));
  const summary = cli('summary', suppOut, supp.digest, '1');
  assert.deepEqual(summary.candidate.attestations.provenance,
    { direct: 0, supplemented: 1, unresolved: 2 });
  const replayed = replayProof(readFileSync(suppOut), supp.digest).report;
  const driveSeq = replayed.candidate.cycles[0].attestations.find(
    row => row.stage === 'drive').seq;
  const explained = cli('explain', suppOut, supp.digest, 'candidate', String(driveSeq));
  assert.equal(explained.record.image.provenance, 'supplemented');
  assert.equal(explained.record.image.name, 'ls_drive');
  const window = cli('window', suppOut, supp.digest, '1', '1', '0', '22000000', '2000000');
  const driveEvent = window.candidate.events.find(row => row.type === 'drive');
  assert.equal(driveEvent.attribution.provenance, 'supplemented');
  // 档案文件大小仍受统一上限约束
  assert.ok(readFileSync(suppOut).length <= proofLimit);
});

test('CLI 拒绝异构建补证且不产生输出文件', () => {
  const basePath = join(dir, 'cli', 'base.lockproof');
  const baseDigest = inspectProof(readFileSync(basePath)).digest;
  const rejected = join(dir, 'cli', 'rejected.lockproof');
  const result = spawnSync(process.execPath, [entry,
    'supplement', basePath, baseDigest, 'candidate', other.file, rejected],
  { encoding: 'utf8' });
  assert.notEqual(result.status, 0);
  assert.equal(JSON.parse(result.stderr).error, 'supplement-build-mismatch');
  assert.ok(!existsSync(rejected));
});
