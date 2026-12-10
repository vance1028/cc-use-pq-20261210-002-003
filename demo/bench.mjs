import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { cli, compile, populate, sample } from '../fixtures/bench-fixture.mjs';
import { inspectProof, replayProof } from '../vault/proof.mjs';

const directory = mkdtempSync(join(tmpdir(), 'lockscope-'));
try {
  const stable = compile(directory, 0);
  const shifted = compile(directory, 5);
  assert.notEqual(stable.image.buildId, shifted.image.buildId);
  console.log(JSON.stringify({
    elf: stable.image.machine,
    baselineBuild: stable.image.buildId,
    candidateBuild: shifted.image.buildId
  }));

  const text = join(directory, 'raw.txt');
  const binary = join(directory, 'normalized.ltx');
  writeFileSync(text, sample(stable).observed);
  assert.equal(cli('record', text, stable.file, '1000', binary).unresolved, 0);
  const sets = [
    { name: 'same', elf: stable, mode: 'normal', verdict: 'equivalent', first: null },
    { name: 'late', elf: shifted, mode: 'normal', verdict: 'different', first: 'drive' },
    { name: 'loss', elf: stable, mode: 'loss', verdict: 'inconclusive', first: null }
  ];
  for (const row of sets) {
    const inputs = populate(directory, stable, row.elf, row.mode);
    const output = join(directory, row.name + '.lockproof');
    const current = cli('compare', ...inputs, output);
    assert.equal(current.state, 'created');
    assert.equal(current.decision.verdict, row.verdict);
    assert.equal(current.decision.cycles[0].firstDifference, row.first);
    assert.equal(current.decision.cycles[1].verdict, 'equivalent');
    assert.equal(cli('compare', ...inputs, output).state, 'duplicate');
    const verified = cli('verify', output, current.digest);
    assert.deepEqual(verified.decision, current.decision);
    assert.equal(cli('summary', output, current.digest, '2').lanes[0].verdicts.equivalent, 1);
    assert.equal(verified.verified, true);
    assert.equal(cli('manifest', output, current.digest).candidate.build, row.elf.image.buildId);
    const window = cli('window', output, current.digest, '1', '1', '0', '22000000', '2000000');
    const drive = window.milestones.find(marker => marker.stage === 'drive');
    const where = cli('explain', output, current.digest, 'candidate', String(drive.candidate[0]));
    assert.equal(where.record.image.name, 'ls_drive');
    const envelope = current.envelope.candidate.status;
    if (row.name === 'late') assert.equal(envelope, 'outside-envelope');
    if (row.name === 'loss') assert.equal(envelope, 'insufficient-evidence');
    if (row.name === 'same') assert.equal(envelope, 'within-envelope');
    console.log(JSON.stringify({
      run: row.name, digest: verified.digest, verdict: row.verdict,
      firstDifference: row.first, envelope, drive, verified: true,
      losses: current.decision.cycles[0].candidateIssues,
      evidence: { pc: where.record.image.pc, symbol: where.record.image.name, anchors: where.record.anchors }
    }));
  }

  // 出厂剥离映像：原始构建身份仍在，但符号缺失使各反馈阶段无法确认
  const stripped = join(directory, 'stripped.elf');
  spawnSync('objcopy', ['--strip-all', stable.file, stripped], { stdio: 'inherit' });
  const partialDebug = join(directory, 'partial-debug.elf');
  spawnSync('objcopy', [
    '--strip-symbol=ls_settle', '--strip-symbol=ls_finish', '--strip-symbol=ls_cancel',
    stable.file, partialDebug
  ], { stdio: 'inherit' });
  const strippedInputs = populate(directory,
    { ...stable, file: stripped }, { ...stable, file: stripped });
  const strippedProof = join(directory, 'stripped.lockproof');
  const before = cli('compare', ...strippedInputs, strippedProof);
  assert.equal(before.decision.verdict, 'inconclusive');
  assert.ok(before.decision.cycles[0].candidateIssues
    .some(issue => issue.reason === 'unresolved-symbol'));

  // 同名不同构建的来件不能采信
  const foreign = spawnSync(process.execPath, [
    new URL('../bin/lockscope.mjs', import.meta.url).pathname,
    'supplement', strippedProof, before.digest, 'candidate', shifted.file,
    join(directory, 'foreign.lockproof')
  ], { encoding: 'utf8' });
  assert.notEqual(foreign.status, 0);
  assert.equal(JSON.parse(foreign.stderr).error, 'supplement-build-mismatch');

  // 部分覆盖的调试工件只恢复它解释的地址（ls_drive），其余阶段继续待核
  const partialOut = join(directory, 'partial-supplement.lockproof');
  const partial = cli('supplement', strippedProof, before.digest,
    'candidate', partialDebug, partialOut);
  const partialReport = replayProof(readFileSync(partialOut), partial.digest).report;
  const partialAttest = partialReport.candidate.cycles[0].attestations;
  assert.equal(partialAttest.find(item => item.stage === 'drive').provenance, 'supplemented');
  assert.ok(partialAttest.filter(item => item.provenance === 'unresolved').length === 2);
  assert.equal(partialReport.decision.verdict, 'inconclusive');

  // 双侧完整补证后阶段恢复比较资格；档案保留剥离映像，调试工件单独可核对
  const baselineOut = join(directory, 'baseline-supplement.lockproof');
  const baselineSide = cli('supplement', strippedProof, before.digest,
    'baseline', stable.file, baselineOut);
  const fullOut = join(directory, 'full-supplement.lockproof');
  const finalSide = cli('supplement', baselineOut, baselineSide.digest,
    'candidate', stable.file, fullOut);
  const finalReport = replayProof(readFileSync(fullOut), finalSide.digest).report;
  assert.equal(finalReport.decision.verdict, 'equivalent');
  assert.ok(finalReport.candidate.cycles[0].attestations
    .every(item => item.provenance === 'supplemented' && item.usable));
  const manifest = inspectProof(readFileSync(fullOut), finalSide.digest);
  assert.equal(manifest.version, 2);
  assert.equal(manifest.candidate.elf, cli('manifest', strippedProof, before.digest).candidate.elf);
  assert.equal(manifest.candidate.debug.digest, stable.image.digest);
  console.log(JSON.stringify({
    run: 'supplement', digest: finalSide.digest,
    verdict: finalReport.decision.verdict,
    runtimeImageKept: manifest.candidate.elf,
    debugArtifact: manifest.candidate.debug.digest,
    provenance: finalReport.candidate.cycles[0].attestations.map(item => item.provenance)
  }));
} finally {
  rmSync(directory, { recursive: true, force: true });
}

