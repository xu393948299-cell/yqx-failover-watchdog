#!/usr/bin/env node
// YQX-FAILOVER-V1-CANDIDATE
// Candidate simulation on the real GitHub state issue.
// DNS adapter is always a mock, so production DNS is never written.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  runOnce,
  createMockDnsAdapter,
  createGithubIssueStateAdapter,
  createMockHealthAdapter,
} from './watchdog-v2.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));

async function main() {
  const config = JSON.parse(fs.readFileSync(path.join(SCRIPT_DIR, 'config.json'), 'utf8'));
  config.mode = 'live'; // required so the mock DNS adapter records simulated switches

  const repository = process.env.GITHUB_REPOSITORY;
  const issueNumber = Number(process.env.STATE_ISSUE_NUMBER);
  const token = process.env.GITHUB_TOKEN;
  if (!repository || !issueNumber || !token) {
    throw new Error('simulation requires GITHUB_REPOSITORY, STATE_ISSUE_NUMBER and GITHUB_TOKEN');
  }

  const stateAdapter = createGithubIssueStateAdapter({
    repository,
    issueNumber,
    token,
    fallbackState: 'origin',
  });
  const initial = await stateAdapter.get();
  const dns = createMockDnsAdapter({
    initialState: initial.dnsState || 'origin',
    config,
    expectedRecordId: config.record.expectedRecordId || 'mock-record-1',
  });

  const runs = [];
  async function runPhase(phase, originOk, count) {
    for (let i = 1; i <= count; i += 1) {
      const health = createMockHealthAdapter({ originOk, cdnOk: true });
      const summary = await runOnce({
        config,
        healthAdapter: health,
        dnsAdapter: dns,
        stateAdapter,
      });
      runs.push({
        phase,
        step: i,
        action: summary.action,
        reason: summary.reason,
        currentDnsState: summary.currentDnsState,
        stateBefore: summary.stateBefore,
        stateAfter: summary.stateAfter,
      });
    }
  }

  await runPhase('origin_down_3', false, 3);
  await runPhase('origin_recovered_6', true, 6);

  const resetState = {
    version: 1,
    dnsState: 'origin',
    failStreak: 0,
    okStreak: 0,
    lastSimulationReset: new Date().toISOString(),
    note: 'candidate simulation reset; schedule disabled, MODE=dry-run',
  };
  await stateAdapter.set(resetState);

  const signature = `INDEP-FAILOVER-SIM-${crypto
    .createHash('sha256')
    .update(JSON.stringify(runs))
    .digest('hex')
    .slice(0, 16)}`;

  const output = {
    signature,
    generatedAt: new Date().toISOString(),
    productionDnsWritten: false,
    dnsAdapter: 'mock',
    stateIssue: `${repository}#${issueNumber}`,
    failThreshold: config.thresholds.fail,
    recoverThreshold: config.thresholds.recover,
    runs,
    finalResetState: resetState,
  };
  console.log(JSON.stringify(output, null, 2));
}

main().catch((error) => {
  console.error(JSON.stringify({ fatal: true, error: String(error.message || error) }, null, 2));
  process.exitCode = 1;
});
