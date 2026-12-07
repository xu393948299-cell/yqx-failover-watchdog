#!/usr/bin/env node
// YQX-FAILOVER-V1-CANDIDATE
// Read-only helper v3: fix GitHub OIDC audience negotiation (official GET + &audience= form).
// Decodes ONLY the JWT `aud` claim for diagnostics (never prints the token or any credential).
// Exchanges GitHub OIDC token for temporary Alibaba Cloud credentials, then calls
// DescribeDomainRecords. It never writes DNS and never prints credentials.

import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));

function percentEncode(value) {
  return encodeURIComponent(String(value))
    .replace(/[!'()*]/g, (ch) => '%' + ch.charCodeAt(0).toString(16).toUpperCase());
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

function httpsJsonRequest({ hostname, method = 'GET', path: reqPath, headers = {}, body = '', timeoutMs = 15000 }) {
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
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`timeout after ${timeoutMs}ms`)));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

// Decode ONLY non-sensitive claims (aud/iss/sub) from a JWT for diagnostics.
// Never logs the token value itself.
function decodeJwtClaims(jwt) {
  try {
    const parts = String(jwt).split('.');
    if (parts.length < 2) return null;
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return { aud: payload.aud, iss: payload.iss, sub: payload.sub };
  } catch {
    return null;
  }
}

async function getGithubOidcToken(audience) {
  const baseUrl = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const token = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!baseUrl || !token) throw new Error('GitHub OIDC request environment is missing');
  // Official form: ACTIONS_ID_TOKEN_REQUEST_URL already carries a query string,
  // so append `&audience=...` and use GET with a bearer header.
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

async function assumeRoleWithOIDC({ oidcToken, roleArn, oidcProviderArn, accountId, audience }) {
  const params = {
    Action: 'AssumeRoleWithOIDC',
    Version: '2015-04-01',
    Format: 'JSON',
    RoleArn: roleArn,
    OIDCProviderArn: oidcProviderArn,
    OIDCToken: oidcToken,
    RoleSessionName: `yqx-describe-${Date.now()}`,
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
          Action: ['alidns:DescribeDomainRecords'],
          Resource: [`acs:alidns:*:${accountId}:domain/yaqixin.com`],
        },
      ],
    });
  }
  const response = await httpsJsonRequest({
    hostname: 'sts.aliyuncs.com',
    method: 'POST',
    path: '/',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: canonicalQuery(params),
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
  };
}

async function aliyunRpc({ credentials, action, params }) {
  const all = {
    ...params,
    Action: action,
    Version: '2015-01-09',
    Format: 'JSON',
    Timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    SignatureNonce: crypto.randomUUID(),
    SignatureMethod: 'HMAC-SHA1',
    SignatureVersion: '1.0',
    AccessKeyId: credentials.accessKeyId,
    SecurityToken: credentials.securityToken,
  };
  const canonical = canonicalQuery(all);
  const stringToSign = `POST&${percentEncode('/')}&${percentEncode(canonical)}`;
  const signature = crypto
    .createHmac('sha1', `${credentials.accessKeySecret}&`)
    .update(stringToSign)
    .digest('base64');
  const response = await httpsJsonRequest({
    hostname: 'alidns.aliyuncs.com',
    method: 'POST',
    path: '/',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: `${canonical}&Signature=${percentEncode(signature)}`,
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

async function main() {
  const config = JSON.parse(fs.readFileSync(path.join(SCRIPT_DIR, 'config.json'), 'utf8'));
  const roleArn = process.env.ALIBABA_ROLE_ARN;
  const providerArn = process.env.ALIBABA_OIDC_PROVIDER_ARN;
  const accountId = process.env.ALIBABA_ACCOUNT_ID;
  if (!roleArn || !providerArn) throw new Error('ALIBABA_ROLE_ARN and ALIBABA_OIDC_PROVIDER_ARN are required');

  const oidcToken = await getGithubOidcToken(config.oidcAudience);
  const claims = decodeJwtClaims(oidcToken);
  console.log(JSON.stringify({ diag: 'oidc-token-claims', expectedAudience: config.oidcAudience, claims }, null, 2));

  const credentials = await assumeRoleWithOIDC({
    oidcToken,
    roleArn,
    oidcProviderArn: providerArn,
    accountId,
    audience: config.oidcAudience,
  });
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

  const records = (result.DomainRecords && result.DomainRecords.Record) || [];
  const projected = records
    .filter((item) => item.RR === config.record.rr)
    .map((item) => ({
      RecordId: item.RecordId,
      RR: item.RR,
      Type: item.Type,
      Value: item.Value,
      Line: item.Line,
      TTL: item.TTL,
      Priority: item.Priority,
      Weight: item.Weight,
      Status: item.Status,
    }));
  const defaultRecord = projected.find((item) => isDefaultLine(item.Line)) || null;
  const signature = `INDEP-DESCRIBE-RECORD-${crypto
    .createHash('sha256')
    .update(JSON.stringify({ domain: config.domain, projected }))
    .digest('hex')
    .slice(0, 16)}`;

  const output = {
    signature,
    generatedAt: new Date().toISOString(),
    readOnly: true,
    domain: config.domain,
    host: config.host,
    recordCount: projected.length,
    records: projected,
    defaultRecord,
  };
  console.log(JSON.stringify(output, null, 2));
  if (!defaultRecord) process.exitCode = 1;
}

main().catch((error) => {
  console.error(JSON.stringify({ fatal: true, error: String(error.message || error) }, null, 2));
  process.exitCode = 1;
});
