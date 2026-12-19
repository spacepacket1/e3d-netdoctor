import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { parsePcapFile } from '../src/e3dPcap.js';
import { buildStructuredFindings, generateReport } from '../src/reportGeneration.js';
import { redactSecurityFindings } from '../src/reportRedaction.js';
import { runCli } from '../src/cli.js';
import { sanitizeSecurityRecord } from '../src/tsharkSecurityFields.js';

const T0 = 1_700_000_000;

function ipRecord(extra) {
  return { ethSrc: 'aa:aa:aa:aa:aa:01', ethDst: 'bb:bb:bb:bb:bb:02', frameLen: '60', protocol: 'TCP', ...extra };
}

const cleartext = [{ ipSrc: '192.168.1.50', ipDst: '192.168.1.9', ftpCommand: 'PASS' }];
const baseRecords = [
  ipRecord({ ipSrc: '192.168.1.50', ipDst: '93.184.216.34', tcpSrcPort: '40000', tcpDstPort: '80', tcpSyn: '1', tcpAck: '0', frameTimeEpoch: String(T0) }),
];

async function parseWith(linkRecords, extra = {}) {
  return parsePcapFile('/tmp/fake.pcap', {
    runTshark: async () => baseRecords,
    runSecurityTshark: async () => linkRecords,
    ...extra,
  });
}

test('parsePcapFile attaches security findings from both passes', async () => {
  const parsed = await parseWith(cleartext);
  assert.equal(parsed.diagnostics.security.findings[0].detector, 'cleartext-credentials');
  assert.equal(parsed.diagnostics.security.summary.suspicious, true);
});

test('parsePcapFile fails soft: a broken security pass warns but the report still parses', async () => {
  const parsed = await parseWith([], {
    runSecurityTshark: async () => { throw new Error("tshark: Some fields aren't valid\nmore"); },
  });
  assert.ok(parsed.rows.length > 0);
  assert.deepEqual(parsed.diagnostics.security.findings, []);
  assert.ok(parsed.diagnostics.warnings.some((w) => w.includes('link/application pass failed')));
});

test('security: false skips the detectors entirely', async () => {
  let called = false;
  const parsed = await parseWith(cleartext, { security: false, runSecurityTshark: async () => { called = true; return cleartext; } });
  assert.equal(called, false);
  assert.equal(parsed.diagnostics.security, null);
  assert.equal('security' in buildStructuredFindings(parsed), false);
});

test('a high-severity finding turns the verdict into "Suspicious traffic" and keeps the performance read', async () => {
  const findings = buildStructuredFindings(await parseWith(cleartext));
  assert.equal(findings.verdict.headline, 'Suspicious traffic');
  assert.equal(findings.verdict.confidence, 'High');
  assert.ok(findings.verdict.performanceVerdict.headline);
  assert.match(findings.verdict.rationale, /Cleartext credentials over FTP/);
});

test('low-severity findings are listed but do not change the verdict', async () => {
  const resolvers = [
    { ipSrc: '192.168.1.50', ipDst: '8.8.8.8', dnsQryName: 'a.example.com', dnsQryType: '1' },
    { ipSrc: '192.168.1.50', ipDst: '1.1.1.1', dnsQryName: 'b.example.com', dnsQryType: '1' },
  ];
  const findings = buildStructuredFindings(await parseWith(resolvers));
  assert.notEqual(findings.verdict.headline, 'Suspicious traffic');
  assert.equal(findings.security.findings.length, 1);
});

test('markdown and html reports render the security section', async () => {
  const report = await generateReport(await parseWith(cleartext), { systemDiagnostics: false, forceFallbackNarrative: true });
  assert.match(report.markdown, /## Security Indicators/);
  assert.match(report.markdown, /\[HIGH\] Cleartext credentials over FTP/);
  assert.match(report.markdown, /T1040/);
  assert.match(report.html, /Security Indicators/);
});

test('redaction withholds IPs, MACs and rationale from security findings', async () => {
  const parsed = await parseWith(cleartext);
  const redacted = redactSecurityFindings(parsed.diagnostics.security);
  const serialized = JSON.stringify(redacted);
  assert.ok(!serialized.includes('192.168.1'));
  assert.equal(redacted.findings[0].detector, 'cleartext-credentials');
  assert.equal(redacted.findings[0].severity, 'high');
  assert.equal(redacted.destinationProfile, undefined);
});

test('sanitizeSecurityRecord keeps credentials out: only presence flags survive', () => {
  const record = sanitizeSecurityRecord({
    httpAuthBasic: 'alice:hunter2',
    telnetData: 'secretkeystrokes',
    formKeys: 'username|password',
    ftpCommand: 'pass',
    tlsHandshakeType: '2|11',
    tlsCertTimes: '2020-01-01 00:00:00 (UTC)|2021-01-01 00:00:00 (UTC)',
  });
  assert.equal(record.httpAuthBasic, '1');
  assert.equal(record.telnetData, '1');
  assert.equal(record.httpPasswordField, '1');
  assert.equal(record.ftpCommand, 'PASS');
  assert.equal(record.tlsHandshakeType, '2');
  assert.equal(Number(record.tlsCertNotAfterEpoch), Date.UTC(2021, 0, 1) / 1000);
  const serialized = JSON.stringify(record);
  assert.ok(!serialized.includes('hunter2'));
  assert.ok(!serialized.includes('secretkeystrokes'));
});

test('non-password form fields are not flagged (e.g. "passenger", "compass")', () => {
  assert.equal(sanitizeSecurityRecord({ formKeys: 'passenger|compass' }).httpPasswordField, '');
  assert.equal(sanitizeSecurityRecord({ formKeys: 'user|pwd' }).httpPasswordField, '1');
});

test('CLI: --blocklist/--baseline/--no-security reach parseFile, and --save-baseline writes a profile', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'nd-sec-'));
  const blocklistPath = path.join(dir, 'block.txt');
  const baselinePath = path.join(dir, 'base.json');
  const savePath = path.join(dir, 'saved.json');
  await fs.writeFile(blocklistPath, '203.0.113.99\n');
  await fs.writeFile(baselinePath, JSON.stringify({ '192.168.1.50': ['1.1.1.1'] }));

  let seenOptions = null;
  const parseFile = async (file, options) => {
    seenOptions = options;
    return { rows: [], diagnostics: { security: { findings: [], summary: {}, destinationProfile: { '192.168.1.50': ['9.9.9.9'] } } } };
  };
  const out = [];
  const stream = { write: (chunk) => out.push(String(chunk)) };
  const code = await runCli(
    ['report', 'x.pcap', '--blocklist', blocklistPath, '--baseline', baselinePath, '--save-baseline', savePath],
    {
      stdout: stream,
      stderr: stream,
      checkTshark: async () => ({ installed: true, version: 'TShark 4.6.0', message: 'tshark detected' }),
      parseFile,
      buildReport: async () => ({ findings: {}, narrative: {}, markdown: '', html: '' }),
    },
  );
  assert.equal(code, 0, out.join(''));
  assert.ok(seenOptions.blocklist.ips.has('203.0.113.99'));
  assert.deepEqual(seenOptions.baselineProfile, { '192.168.1.50': ['1.1.1.1'] });
  assert.deepEqual(JSON.parse(await fs.readFile(savePath, 'utf8')), { '192.168.1.50': ['9.9.9.9'] });
});

test('self-signed detection: identical issuer/subject halves on a lone certificate only', () => {
  const selfSigned = sanitizeSecurityRecord({ tlsCertLengths: '357', tlsCertNamesUtf8: 'old.example|old.example' });
  assert.equal(selfSigned.tlsCertSelfSigned, '1');
  const fullDn = sanitizeSecurityRecord({ tlsCertLengths: '500', tlsCertNamesUtf8: 'Acme|Acme Root|Acme|Acme Root', tlsCertNamesPrintable: 'US|US' });
  assert.equal(fullDn.tlsCertSelfSigned, '1');
  const caSigned = sanitizeSecurityRecord({ tlsCertLengths: '500', tlsCertNamesUtf8: 'Acme|Acme CA|Acme|host.example' });
  assert.equal(caSigned.tlsCertSelfSigned, '');
  const chain = sanitizeSecurityRecord({ tlsCertLengths: '500|600', tlsCertNamesUtf8: 'a|a' });
  assert.equal(chain.tlsCertSelfSigned, '');
  const odd = sanitizeSecurityRecord({ tlsCertLengths: '500', tlsCertNamesUtf8: 'a|b|c' });
  assert.equal(odd.tlsCertSelfSigned, '');
  assert.equal(sanitizeSecurityRecord({}).tlsCertSelfSigned, '');
});

async function runReportCli(extraArgs, env) {
  const saved = { a: process.env.ANTHROPIC_API_KEY, o: process.env.OPENAI_API_KEY };
  delete process.env.ANTHROPIC_API_KEY;
  delete process.env.OPENAI_API_KEY;
  Object.assign(process.env, env);
  const out = [];
  const err = [];
  let reportOptions = null;
  try {
    const code = await runCli(['report', 'x.pcap', ...extraArgs], {
      stdout: { write: (c) => out.push(String(c)) },
      stderr: { write: (c) => err.push(String(c)) },
      checkTshark: async () => ({ installed: true, version: 'TShark 4.6.0', message: 'tshark detected' }),
      parseFile: async () => ({ rows: [], diagnostics: {} }),
      buildReport: async (_parsed, options) => {
        reportOptions = options;
        return { findings: {}, narrative: { source: 'fallback', warning: 'boom' }, markdown: '', html: '' };
      },
    });
    return { code, err: err.join(''), reportOptions };
  } finally {
    for (const [k, v] of [['ANTHROPIC_API_KEY', saved.a], ['OPENAI_API_KEY', saved.o]]) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  }
}

test('CLI: report without --narrative never uses AI, even with a key set', async () => {
  const r = await runReportCli([], { ANTHROPIC_API_KEY: 'sk-test' });
  assert.equal(r.code, 0);
  assert.equal(r.reportOptions.forceFallbackNarrative, true);
});

test('CLI: --narrative without a key fails clearly and does not build a report', async () => {
  const r = await runReportCli(['--narrative'], {});
  assert.equal(r.code, 1);
  assert.match(r.err, /ANTHROPIC_API_KEY or OPENAI_API_KEY/);
  assert.equal(r.reportOptions, null);
});

test('CLI: --narrative with a key enables AI, discloses it, and reports fallback', async () => {
  const r = await runReportCli(['--narrative'], { OPENAI_API_KEY: 'sk-test' });
  assert.equal(r.code, 0);
  assert.ok(!r.reportOptions.forceFallbackNarrative);
  assert.ok(!r.reportOptions.hostedNarrative, 'must never use the paid hosted narrative');
  assert.match(r.err, /OpenAI/);
  assert.match(r.err, /--redact/);
  assert.match(r.err, /failed, used the template instead \(boom\)/);
});

test('report --redact leaks no MAC address or local IP in any format, including gateway MACs beside remote addresses', async () => {
  const gw = 'aa:aa:aa:aa:aa:01';
  const host = 'aa:aa:aa:aa:aa:50';
  const row = (over) => ({
    Group: 'Group1', 'Client Port': '40000', 'Server Port': '443', 'Client Bytes': 500, 'Server Bytes': 500,
    Packets: 6, Protocol: 'tcp', 'TCP Retransmissions': 0, 'TCP Duplicate ACKs': 0, 'TCP Out-of-Order': 0,
    'TCP Zero-Window Stalls': 0, 'TCP RTT Samples': 0, 'DNS Response Samples': 0, ...over,
  });
  const rows = [
    row({ 'Client Addr': '192.168.1.50', 'Client MAC': host, 'Server Addr': '8.8.8.8', 'Server MAC': gw }),
    // DNS reply seen from the remote side: gateway MAC sits next to a public address, and
    // both ends are non-local so this row used to become a "chatty device" named by the MAC.
    row({ 'Client Addr': '1.1.1.1', 'Client MAC': gw, 'Server Addr': '8.8.4.4', 'Server MAC': gw, Protocol: 'udp' }),
    row({ 'Client Addr': '1.1.1.1', 'Client MAC': gw, 'Server Addr': '192.168.1.50', 'Server MAC': host }),
    row({ 'Client Addr': '192.168.1.1', 'Client MAC': gw, 'Server Addr': '203.0.113.9', 'Server MAC': gw }),
  ];
  for (const format of ['json', 'markdown', 'html']) {
    const out = [];
    const code = await runCli(['report', 'x.pcap', '--redact', '--no-system-diagnostics', '--format', format], {
      stdout: { write: (c) => out.push(String(c)) },
      stderr: { write: (c) => out.push(String(c)) },
      checkTshark: async () => ({ installed: true, version: 'TShark 4.6.0', message: 'tshark detected' }),
      parseFile: async () => ({ rows, diagnostics: {} }),
    });
    assert.equal(code, 0, out.join(''));
    const text = out.join('');
    assert.ok(!/([0-9a-f]{2}:){5}[0-9a-f]{2}/i.test(text), `${format}: a MAC address survived --redact`);
    assert.ok(!text.includes('192.168.1.'), `${format}: a local IP survived --redact`);
  }
});
