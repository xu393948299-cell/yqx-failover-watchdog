#!/usr/bin/env node
// YQX-FAILOVER-V1-CANDIDATE
// Local-first candidate watchdog. No dependency, no production write by default.
// --self-test runs deterministic simulated scenarios without network or cloud calls.

import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));

function percentEncode(value) {
  return encodeURIComponent(String(value))
    .replace(/[!'()*]/g, (ch) => '%' + ch.charCodeAt(0).toString(16).toUpperCase())
    .replace(/%20/g, '%20');
}

function canonicalQuery(params) {
  return Object.keys(params)
    .filter((key) => params[key] !== undefined && params[key] !== null)
    .sort()
    .map((key) => `${percentEncode(key)}=${percentEncode(params[key])}`)
    .join('&');
}

function parseJsonOrThrow(text, context) {
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Error(`${context}: invalid JSON response: ${String(error.message || error)}`);
  }
}

function httpsJsonRequest({ hostname, method = 'GET', path: reqPath, headers = {}, body = '', timeoutMs = 10000 }) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname,
        port: 443,
        method,
        path: reqPath,
        headers: { ...headers, ...(body ? { 'Content-Length': Buffer.byteLength(body) } : {}) },
        rejectUnauthorized: true,
      },
      (res) => {
        let data = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          data += chunk;
        });
        res.on('end', () => resolve({ status: res.statusCode || 0, headers: res.headers, body: data }));
      },
    );
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`timeout after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function checkHttpEndpoint({ ip, host, endpoint, config }) {
  const nonce = crypto.randomBytes(6).toString('hex');
  const sep = endpoint.includes('?') ? '&' : '?';
  const reqPath = `${endpoint}${sep}__yqxwatch=${nonce}`;
  const started = Date.now();

  return new Promise((resolve) => {
    const req = https.request(
      {
        host: ip,
        port: 443,
        method: 'GET',
        path: reqPath,
        servername: host,
        rejectUnauthorized: true,
        headers: {
          Host: host,
          'User-Agent': 'YQX-Failover-Watchdog/1.0',
          'Cache-Control': 'no-cache',
          Connection: 'close',
        },
      },
      (res) => {
        let bytes = 0;
        let truncated = false;
        res.on('data', (chunk) => {
          bytes += chunk.length;
          if (bytes > config.thresholds.maxBodyBytes) {
            truncated = true;
            req.destroy(new Error('response too large'));
          }
        });
        res.on('end', () => {
          const status = res.statusCode || 0;
          resolve({
            endpoint,
            status,
            ok: !truncated && status >= 200 && status < 400,
            bytes,
            ms: Date.now() - started,
            server: String(res.headers.server || ''),
          });
        });
      },
    );
    req.setTimeout(config.thresholds.timeoutMs, () => {
      req.destroy(new Error(`timeout after ${config.thresholds.timeoutMs}ms`));
    });
    req.on('error', (error) => {
      resolve({
        endpoint,
        status: 0,
        ok: false,
        bytes: 0,
        ms: Date.now() - started,
        error: String(error.message || error),
      });
    });
    req.end();
  });
}

async function checkGroup({ ip, host, endpoints, config }) {
  const details = [];
  for (const endpoint of endpoints) {
    details.push(await checkHttpEndpoint({ ip, host, endpoint, config }));
  }
  return { ok: details.every((item) => item.ok), details };
}

async function getGithubOidcToken(audience) {
  const baseUrl = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const token = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!baseUrl || !token) throw new Error('GitHub OIDC request environment is missing');
  // Official form: ACTIONS_ID_TOKEN_REQUEST_URL already carries a query string,
  // so append `&audience=...` and use GET (POST body audience is ignored by GitHub).
  const joiner = baseUrl.includes('?') ? '&' : '?';
  const requestUrl = `${baseUrl}${joiner}audience=${encodeURIComponent(audience)}`;
  const response = await fetch(requestUrl, {
    method: 'GET',
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
  });
  if (!response.ok) throw new Error(`GitHub OIDC token request failed: HTTP ${response.status}`);
  const body = await response.json();
  if (!body || !body.value) throw new Error('GitHub OIDC token response has no value');
  return body.value;
}

async function assumeRoleWithOIDC({ oidcToken, roleArn, oidcProviderArn, audience, accountId }) {
  const params = {
    Action: 'AssumeRoleWithOIDC',
    Version: '2015-04-01',
    Format: 'JSON',
    RoleArn: roleArn,
    OIDCProviderArn: oidcProviderArn,
    OIDCToken: oidcToken,
    RoleSessionName: `yqx-failover-${Date.now()}`,
    DurationSeconds: 900,
    Timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    SignatureNonce: crypto.randomUUID(),
  };
  if (accountId) {
    params.Policy = JSON.stringify({
      Version: '1',
      Statement: [
        {
          Effect: 'Allow',
          Action: ['alidns:DescribeDomainRecords', 'alidns:UpdateDomainRecord'],
          Resource: [`acs:alidns:*:${accountId}:domain/yaqixin.com`],
        },
      ],
    });
  }
  const body = canonicalQuery(params);
  const response = await httpsJsonRequest({
    hostname: 'sts.aliyuncs.com',
    method: 'POST',
    path: '/',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body,
    timeoutMs: 15000,
  });
  const parsed = parseJsonOrThrow(response.body, 'AssumeRoleWithOIDC');
  const credentials = parsed.Credentials;
  if (!credentials || !credentials.AccessKeyId || !credentials.AccessKeySecret || !credentials.SecurityToken) {
    throw new Error(`AssumeRoleWithOIDC failed: ${parsed.Code || 'no credentials returned'}`);
  }
  return {
    accessKeyId: credentials.AccessKeyId,
    accessKeySecret: credentials.AccessKeySecret,
    securityToken: credentials.SecurityToken,
    expiration: credentials.Expiration || '',
  };
}

async function aliyunRpc({ credentials, action, params, version = '2015-01-09' }) {
  const all = {
    ...params,
    Action: action,
    Version: version,
    Format: 'JSON',
    Timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    SignatureNonce: crypto.randomUUID(),
    SignatureMethod: 'HMAC-SHA1',
    SignatureVersion: '1.0',
    AccessKeyId: credentials.accessKeyId,
  };
  if (credentials.securityToken) all.SecurityToken = credentials.securityToken;
  const canonical = canonicalQuery(all);
  const stringToSign = `POST&${percentEncode('/')}&${percentEncode(canonical)}`;
  const signature = crypto
    .createHmac('sha1', `${credentials.accessKeySecret}&`)
    .update(stringToSign)
    .digest('base64');
  const body = `${canonical}&Signature=${percentEncode(signature)}`;
  const response = await httpsJsonRequest({
    hostname: 'alidns.aliyuncs.com',
    method: 'POST',
    path: '/',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body,
    timeoutMs: 15000,
  });
  const parsed = parseJsonOrThrow(response.body, `Alidns ${action}`);
  if (parsed.Code) throw new Error(`Alidns ${action} failed: ${parsed.Code} ${parsed.Message || ''}`);
  return parsed;
}

function normalizeLine(line) {
  return String(line || '').toLowerCase().replace(/\s/g, '');
}

function isDefaultLine(line) {
  const normalized = normalizeLine(line);
  return normalized === '' || normalized === 'default' || normalized === '默认';
}

function classifyRecord(record) {
  if (!record) return 'unknown';
  if (!isDefaultLine(record.Line)) return 'unknown';
  const value = String(record.Value || '');
  if (record.Type === 'A' && value === '47.254.42.29') return 'origin';
  if (record.Type === 'CNAME' && value === 'www.yaqixin.com.queniuaa.com') return 'cdn';
  return 'unknown';
}

function createRealDnsAdapter({ credentials, config }) {
  return {
    async describe() {
      const result = await aliyunRpc({
        credentials,
        action: 'DescribeDomainRecords',
        params: {
          DomainName: config.domain,
          RRKeyWord: config.record.rr,
          PageNumber: 1,
          PageSize: 100,
        },
      });
      const records = result.DomainRecords?.Record || [];
      const record = records.find(
        (item) => item.RR === config.record.rr && isDefaultLine(item.Line),
      );
      if (!record) throw new Error('default www record not found');
      return record;
    },
    async update(target) {
      const current = await this.describe();
      return aliyunRpc({
        credentials,
        action: 'UpdateDomainRecord',
        params: {
          RecordId: current.RecordId,
          RR: config.record.rr,
          Type: target.type,
          Value: target.value,
          TTL: config.record.ttl,
          Line: config.record.line,
        },
      });
    },
  };
}

function createMockDnsAdapter({ initialState = 'origin', config, expectedRecordId = '' }) {
  let current = {
    RecordId: expectedRecordId || 'mock-record-1',
    RR: config.record.rr,
    Line: config.record.line,
    Type: initialState === 'cdn' ? 'CNAME' : 'A',
    Value: initialState === 'cdn' ? config.cdnCname : config.originIp,
  };
  let writes = 0;
  return {
    async describe() {
      return { ...current };
    },
    async update(target) {
      current = {
        ...current,
        Type: target.type,
        Value: target.value,
      };
      writes += 1;
      return { RequestId: `mock-${writes}` };
    },
    getWrites() {
      return writes;
    },
  };
}

function createInMemoryStateAdapter(initialState) {
  let state = { version: 1, dnsState: initialState, failStreak: 0, okStreak: 0, ...{} };
  return {
    async get() {
      return { ...state };
    },
    async set(next) {
      state = { ...next };
      return { ...state };
    },
  };
}

function createLocalFileStateAdapter(filePath, fallbackState = 'origin') {
  const empty = { version: 1, dnsState: fallbackState, failStreak: 0, okStreak: 0 };
  return {
    async get() {
      if (!fs.existsSync(filePath)) return { ...empty };
      try {
        return { ...empty, ...JSON.parse(fs.readFileSync(filePath, 'utf8')) };
      } catch {
        return { ...empty };
      }
    },
    async set(next) {
      fs.writeFileSync(filePath, `${JSON.stringify(next, null, 2)}\n`, 'utf8');
      return { ...next };
    },
  };
}

async function githubApi({ method, endpoint, token, body }) {
  const response = await fetch(`https://api.github.com${endpoint}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  if (response.status === 404 && method === 'GET') return null;
  const text = await response.text();
  if (!response.ok) throw new Error(`GitHub API ${method} ${endpoint} failed: HTTP ${response.status} ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : null;
}

function createGithubIssueStateAdapter({ repository, issueNumber, token, fallbackState = 'origin' }) {
  const endpoint = `/repos/${repository}/issues/${issueNumber}`;
  const empty = { version: 1, dnsState: fallbackState, failStreak: 0, okStreak: 0 };
  return {
    async get() {
      const issue = await githubApi({ method: 'GET', endpoint, token });
      if (!issue) return { ...empty };
      try {
        return { ...empty, ...JSON.parse(issue.body || '{}') };
      } catch {
        return { ...empty };
      }
    },
    async set(next) {
      await githubApi({ method: 'PATCH', endpoint, token, body: { body: JSON.stringify(next, null, 2) } });
      return { ...next };
    },
  };
}

function createMockHealthAdapter({ originOk = true, cdnOk = true } = {}) {
  return {
    async checkOrigin() {
      return { ok: originOk, details: [{ endpoint: '/robots.txt', ok: originOk }, { endpoint: '/wp-login.php', ok: originOk }] };
    },
    async checkCdn() {
      return { ok: cdnOk, details: [{ endpoint: '/robots.txt', ok: cdnOk }, { endpoint: '/', ok: cdnOk }] };
    },
  };
}

async function runOnce({ config, healthAdapter, dnsAdapter, stateAdapter, killSwitch = false, now = new Date() }) {
  const state = await stateAdapter.get();
  const originHealth = await healthAdapter.checkOrigin();
  const cdnHealth = await healthAdapter.checkCdn();
  const record = await dnsAdapter.describe();
  const currentState = classifyRecord(record);

  const summary = {
    timestamp: now.toISOString(),
    mode: config.mode,
    killSwitch,
    originHealthy: originHealth.ok,
    cdnHealthy: cdnHealth.ok,
    currentDnsState: currentState,
    recordId: record.RecordId || '',
    action: 'none',
    reason: '',
    wouldSwitch: '',
    stateBefore: { ...state },
  };

  if (killSwitch) {
    summary.reason = 'kill_switch_active';
    await stateAdapter.set(state);
    return summary;
  }
  if (currentState === 'unknown') {
    summary.reason = 'dns_record_unexpected_abort';
    await stateAdapter.set(state);
    return summary;
  }
  if (config.record.expectedRecordId && String(record.RecordId) !== String(config.record.expectedRecordId)) {
    summary.reason = 'record_id_mismatch_abort';
    await stateAdapter.set(state);
    return summary;
  }

  let next = { ...state };
  if (next.dnsState !== currentState) {
    next.dnsState = currentState;
    next.failStreak = 0;
    next.okStreak = 0;
  }

  const targetToOrigin = { type: 'A', value: config.originIp, state: 'origin' };
  const targetToCdn = { type: 'CNAME', value: config.cdnCname, state: 'cdn' };
  let target = null;

  if (originHealth.ok) {
    next.failStreak = 0;
    next.okStreak = Number(next.okStreak || 0) + 1;
    if (currentState === 'cdn' && next.okStreak >= config.thresholds.recover && cdnHealth.ok) {
      target = targetToOrigin;
    } else if (currentState === 'cdn' && !cdnHealth.ok) {
      summary.reason = 'cdn_unhealthy_no_recovery';
    }
  } else {
    next.okStreak = 0;
    next.failStreak = Number(next.failStreak || 0) + 1;
    if (currentState === 'origin' && next.failStreak >= config.thresholds.fail && cdnHealth.ok) {
      target = targetToCdn;
    } else if (currentState === 'origin' && !cdnHealth.ok) {
      summary.reason = 'cdn_unhealthy_no_failover';
    }
  }

  if (target) {
    summary.wouldSwitch = target.state;
    if (config.mode === 'live') {
      await dnsAdapter.update({ type: target.type, value: target.value });
      const after = await dnsAdapter.describe();
      if (classifyRecord(after) !== target.state) throw new Error('DNS verification failed after update');
      next.dnsState = target.state;
      next.failStreak = 0;
      next.okStreak = 0;
      summary.currentDnsState = target.state;
      summary.action = `switch_to_${target.state}`;
      summary.reason = 'verified';
    } else {
      summary.action = 'dry_run_no_write';
      summary.reason = 'candidate_mode';
    }
  } else if (!summary.reason) {
    summary.reason = originHealth.ok ? 'origin_healthy' : 'below_failure_threshold';
  }

  next.lastRun = summary.timestamp;
  next.lastDecision = summary.action || summary.reason;
  await stateAdapter.set(next);
  summary.stateAfter = { ...next };
  summary.originHealthDetails = originHealth.details;
  summary.cdnHealthDetails = cdnHealth.details;
  return summary;
}

async function selfTest() {
  const baseConfig = JSON.parse(fs.readFileSync(path.join(SCRIPT_DIR, 'config.json'), 'utf8'));
  // Mock adapter must use the same RecordId guard as config so the record_id_mismatch
  // safety check does not falsely abort when a real expectedRecordId has been filled in.
  const mockRecordId = baseConfig.record.expectedRecordId || 'mock-record-1';
  const cases = [];

  async function runCase({ name, originSeries, cdnSeries = [true], initialState = 'origin', mode = 'live', killSwitch = false, expected }) {
    const config = { ...baseConfig, mode, thresholds: { ...baseConfig.thresholds } };
    const dns = createMockDnsAdapter({ initialState, config, expectedRecordId: mockRecordId });
    const state = createInMemoryStateAdapter(initialState);
    let last = null;
    for (let i = 0; i < originSeries.length; i += 1) {
      const health = createMockHealthAdapter({
        originOk: originSeries[i],
        cdnOk: cdnSeries[Math.min(i, cdnSeries.length - 1)],
      });
      last = await runOnce({ config, healthAdapter: health, dnsAdapter: dns, stateAdapter: state, killSwitch, now: new Date(Date.UTC(2026, 11, 6, 12, 0, i)) });
    }
    const passed = expected(last, dns.getWrites());
    cases.push({ name, passed, finalDnsState: last.currentDnsState, writes: dns.getWrites(), action: last.action, reason: last.reason });
  }

  await runCase({ name: 'origin healthy 3 runs, no switch', originSeries: [true, true, true], expected: (r, w) => r.currentDnsState === 'origin' && w === 0 });
  await runCase({ name: 'origin down 2 runs, below threshold', originSeries: [false, false], expected: (r, w) => r.currentDnsState === 'origin' && w === 0 });
  await runCase({ name: 'origin down 3 runs, failover to CDN', originSeries: [false, false, false], expected: (r, w) => r.currentDnsState === 'cdn' && w === 1 && r.action === 'switch_to_cdn' });
  await runCase({ name: 'origin down but CDN down, no switch', originSeries: [false, false, false], cdnSeries: [false], expected: (r, w) => r.currentDnsState === 'origin' && w === 0 && r.reason === 'cdn_unhealthy_no_failover' });
  await runCase({ name: 'starting CDN, origin recovers 5 runs, no switch', originSeries: [true, true, true, true, true], initialState: 'cdn', expected: (r, w) => r.currentDnsState === 'cdn' && w === 0 });
  await runCase({ name: 'starting CDN, origin recovers 6 runs, switch back', originSeries: [true, true, true, true, true, true], initialState: 'cdn', expected: (r, w) => r.currentDnsState === 'origin' && w === 1 && r.action === 'switch_to_origin' });
  await runCase({ name: 'dry-run mode never writes', originSeries: [false, false, false, false], mode: 'dry-run', expected: (r, w) => r.currentDnsState === 'origin' && w === 0 && r.action === 'dry_run_no_write' });
  await runCase({ name: 'kill switch never writes', originSeries: [false, false, false, false], killSwitch: true, expected: (r, w) => r.currentDnsState === 'origin' && w === 0 && r.reason === 'kill_switch_active' });

  // Unexpected DNS record must abort.
  {
    const config = { ...baseConfig, mode: 'live' };
    const dns = createMockDnsAdapter({ initialState: 'origin', config, expectedRecordId: mockRecordId });
    dns.describe = async () => ({ RecordId: mockRecordId, RR: 'www', Type: 'CNAME', Value: 'unexpected.example', Line: 'default' });
    const state = createInMemoryStateAdapter('origin');
    const health = createMockHealthAdapter({ originOk: false, cdnOk: true });
    const result = await runOnce({ config, healthAdapter: health, dnsAdapter: dns, stateAdapter: state });
    cases.push({ name: 'unexpected DNS record aborts', passed: result.reason === 'dns_record_unexpected_abort' && dns.getWrites() === 0, finalDnsState: result.currentDnsState, writes: dns.getWrites(), action: result.action, reason: result.reason });
  }

  const signature = `INDEP-FAILOVER-SELFTEST-${crypto.createHash('sha256').update(JSON.stringify(cases)).digest('hex').slice(0, 16)}`;
  const report = {
    signature,
    generatedAt: new Date().toISOString(),
    passed: cases.filter((item) => item.passed).length,
    total: cases.length,
    cases,
  };
  console.log(JSON.stringify(report, null, 2));
  if (report.passed !== report.total) process.exitCode = 1;
}

async function main() {
  if (process.argv.includes('--self-test')) {
    await selfTest();
    return;
  }

  const config = JSON.parse(fs.readFileSync(path.join(SCRIPT_DIR, 'config.json'), 'utf8'));
  if (process.env.MODE) config.mode = process.env.MODE;
  if (process.env.FAIL_THRESHOLD) config.thresholds.fail = Number(process.env.FAIL_THRESHOLD);
  if (process.env.RECOVER_THRESHOLD) config.thresholds.recover = Number(process.env.RECOVER_THRESHOLD);
  const killSwitch = String(process.env.KILL_SWITCH || 'false').toLowerCase() === 'true';

  const fallbackState = String(process.env.INITIAL_DNS_STATE || 'origin');
  let stateAdapter;
  if (process.env.STATE_ISSUE_NUMBER) {
    if (!process.env.GITHUB_REPOSITORY || !process.env.GITHUB_TOKEN) throw new Error('GitHub issue state requires GITHUB_REPOSITORY and GITHUB_TOKEN');
    stateAdapter = createGithubIssueStateAdapter({
      repository: process.env.GITHUB_REPOSITORY,
      issueNumber: Number(process.env.STATE_ISSUE_NUMBER),
      token: process.env.GITHUB_TOKEN,
      fallbackState,
    });
  } else {
    stateAdapter = createLocalFileStateAdapter(path.join(SCRIPT_DIR, 'state.json'), fallbackState);
  }

  let dnsAdapter;
  if (config.mode === 'live') {
    const roleArn = process.env.ALIBABA_ROLE_ARN;
    const providerArn = process.env.ALIBABA_OIDC_PROVIDER_ARN;
    if (!roleArn || !providerArn) throw new Error('live mode requires ALIBABA_ROLE_ARN and ALIBABA_OIDC_PROVIDER_ARN');
    if (!config.record.expectedRecordId) throw new Error('live mode requires expectedRecordId in config.json');
    if (!process.env.STATE_ISSUE_NUMBER) throw new Error('live mode requires STATE_ISSUE_NUMBER for durable state');
    const oidcToken = await getGithubOidcToken(config.oidcAudience);
    const credentials = await assumeRoleWithOIDC({
      oidcToken,
      roleArn,
      oidcProviderArn: providerArn,
      audience: config.oidcAudience,
      accountId: process.env.ALIBABA_ACCOUNT_ID,
    });
    dnsAdapter = createRealDnsAdapter({ credentials, config });
  } else {
    const state = await stateAdapter.get();
    dnsAdapter = createMockDnsAdapter({ initialState: state.dnsState || 'origin', config, expectedRecordId: config.record.expectedRecordId || 'mock-record-1' });
  }

  const healthAdapter = {
    async checkOrigin() {
      return checkGroup({ ip: config.originIp, host: config.host, endpoints: config.endpoints.origin, config });
    },
    async checkCdn() {
      return checkGroup({ ip: config.cdnIp, host: config.host, endpoints: config.endpoints.cdn, config });
    },
  };

  const result = await runOnce({ config, healthAdapter, dnsAdapter, stateAdapter, killSwitch });
  console.log(JSON.stringify(result, null, 2));
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((error) => {
    console.error(JSON.stringify({ fatal: true, error: String(error.message || error) }, null, 2));
    process.exitCode = 1;
  });
}

export {
  runOnce,
  createMockDnsAdapter,
  createGithubIssueStateAdapter,
  createMockHealthAdapter,
};
