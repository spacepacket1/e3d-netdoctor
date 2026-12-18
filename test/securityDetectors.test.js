import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  detectSecurityFindings,
  parseBlocklist,
  shannonEntropy,
} from '../src/securityDetectors.js';

const T0 = 1_700_000_000;

function syn(src, dst, dstPort, time, srcPort = 40000) {
  return { ipSrc: src, ipDst: dst, tcpSrcPort: String(srcPort), tcpDstPort: String(dstPort), tcpSyn: '1', tcpAck: '0', frameTimeEpoch: String(time), ethSrc: 'aa:aa:aa:aa:aa:01' };
}

function synAck(src, dst, srcPort, dstPort, time) {
  return { ipSrc: src, ipDst: dst, tcpSrcPort: String(srcPort), tcpDstPort: String(dstPort), tcpSyn: '1', tcpAck: '1', frameTimeEpoch: String(time) };
}

function ids(result) {
  return result.findings.map((finding) => finding.detector);
}

test('detects a port scan: many ports on one host, mostly unanswered', () => {
  const ipRecords = [];
  for (let port = 1; port <= 30; port += 1) ipRecords.push(syn('192.168.1.50', '192.168.1.1', port, T0 + port * 0.01, 50000 + port));
  const result = detectSecurityFindings({ ipRecords });
  assert.deepEqual(ids(result), ['port-scan']);
  assert.equal(result.findings[0].severity, 'high');
  assert.equal(result.findings[0].confidence, 'High');
  assert.deepEqual(result.findings[0].mitre, ['T1046']);
  assert.equal(result.summary.suspicious, true);
});

test('detects a host sweep on one port', () => {
  const ipRecords = [];
  for (let host = 1; host <= 25; host += 1) ipRecords.push(syn('10.0.0.5', `10.0.1.${host}`, 22, T0 + host, 50000 + host));
  const result = detectSecurityFindings({ ipRecords });
  assert.ok(ids(result).includes('host-sweep'));
});

test('does not flag a scan when the connections are answered (a busy but healthy client)', () => {
  const ipRecords = [];
  for (let port = 1; port <= 30; port += 1) {
    ipRecords.push(syn('192.168.1.50', '93.184.216.34', port, T0 + port, 50000 + port));
    ipRecords.push(synAck('93.184.216.34', '192.168.1.50', port, 50000 + port, T0 + port + 0.02));
  }
  assert.deepEqual(detectSecurityFindings({ ipRecords }).findings.filter((f) => f.detector === 'port-scan'), []);
});

test('detects internal SMB fan-out but ignores internet destinations', () => {
  const internal = [];
  for (let host = 1; host <= 6; host += 1) internal.push(syn('192.168.1.50', `192.168.1.${100 + host}`, 445, T0 + host, 50000 + host));
  assert.ok(ids(detectSecurityFindings({ ipRecords: internal })).includes('lateral-fanout'));

  const external = [];
  for (let host = 1; host <= 6; host += 1) external.push(syn('192.168.1.50', `8.8.8.${host}`, 445, T0 + host, 50000 + host));
  assert.ok(!ids(detectSecurityFindings({ ipRecords: external })).includes('lateral-fanout'));
});

test('flags regular external connections as low-confidence beaconing, not jittery or bursty ones', () => {
  const regular = [];
  for (let i = 0; i < 7; i += 1) regular.push(syn('192.168.1.50', '203.0.113.9', 443, T0 + i * 5, 50000 + i));
  const beacon = detectSecurityFindings({ ipRecords: regular }).findings.find((f) => f.detector === 'beaconing');
  assert.ok(beacon);
  assert.equal(beacon.confidence, 'Low');

  const jittery = [0, 1, 9, 10, 25, 26, 40].map((offset, i) => syn('192.168.1.50', '203.0.113.9', 443, T0 + offset, 50000 + i));
  assert.ok(!ids(detectSecurityFindings({ ipRecords: jittery })).includes('beaconing'));

  const burst = [];
  for (let i = 0; i < 10; i += 1) burst.push(syn('192.168.1.50', '203.0.113.9', 443, T0 + i * 0.1, 50000 + i));
  assert.ok(!ids(detectSecurityFindings({ ipRecords: burst })).includes('beaconing'));
});

test('needs at least five beacon intervals', () => {
  const few = [];
  for (let i = 0; i < 5; i += 1) few.push(syn('192.168.1.50', '203.0.113.9', 443, T0 + i * 5, 50000 + i));
  assert.ok(!ids(detectSecurityFindings({ ipRecords: few })).includes('beaconing'));
});

test('flags DNS tunneling by volume of unique high-entropy subdomains, not by one random name', () => {
  const rand = 'q9x2k7vb4m1zt8ncj3wl5ph6rd0fy';
  const tunnel = [];
  for (let i = 0; i < 20; i += 1) {
    tunnel.push({ ipSrc: '192.168.1.50', ipDst: '8.8.8.8', dnsQryName: `${rand.slice(i % 5)}${i}${rand.slice(0, 10 + (i % 7))}.t.evil.example`, dnsQryType: '1' });
  }
  assert.ok(ids(detectSecurityFindings({ linkRecords: tunnel })).includes('dns-tunneling'));

  const oneCdn = [{ ipSrc: '192.168.1.50', ipDst: '8.8.8.8', dnsQryName: `${rand}.cdn.example`, dnsQryType: '1' }];
  assert.deepEqual(ids(detectSecurityFindings({ linkRecords: oneCdn })), []);
});

test('flags heavy TXT querying and multiple external resolvers (low severity)', () => {
  const txt = Array.from({ length: 12 }, (_, i) => ({ ipSrc: '192.168.1.50', ipDst: '192.168.1.1', dnsQryName: `a${i}.example.com`, dnsQryType: '16' }));
  assert.ok(ids(detectSecurityFindings({ linkRecords: txt })).includes('dns-txt-volume'));

  const resolvers = [
    { ipSrc: '192.168.1.50', ipDst: '8.8.8.8', dnsQryName: 'a.example.com', dnsQryType: '1' },
    { ipSrc: '192.168.1.50', ipDst: '1.1.1.1', dnsQryName: 'b.example.com', dnsQryType: '1' },
  ];
  const result = detectSecurityFindings({ linkRecords: resolvers });
  assert.equal(result.findings[0].detector, 'dns-resolver-bypass');
  assert.equal(result.summary.suspicious, false);
});

test('flags cleartext credentials without ever recording the secret', () => {
  const linkRecords = [
    { ipSrc: '192.168.1.50', ipDst: '192.168.1.9', ftpCommand: 'PASS', ftpArg: 'hunter2' },
    { ipSrc: '192.168.1.50', ipDst: '192.168.1.10', httpAuthBasic: 'dXNlcjpwYXNz' },
    { ipSrc: '192.168.1.50', ipDst: '192.168.1.11', tcpDstPort: '23', telnetData: 'root' },
    { ipSrc: '192.168.1.50', ipDst: '192.168.1.12', httpPasswordField: '1' },
  ];
  const result = detectSecurityFindings({ linkRecords });
  assert.equal(result.findings.length, 4);
  assert.ok(result.findings.every((f) => f.severity === 'high'));
  const serialized = JSON.stringify(result);
  assert.ok(!serialized.includes('hunter2'));
  assert.ok(!serialized.includes('dXNlcjpwYXNz'));
});

test('FTP USER alone, or HTTP without credentials, is not flagged', () => {
  const linkRecords = [{ ipSrc: '192.168.1.50', ipDst: '192.168.1.9', ftpCommand: 'USER' }, { ipSrc: '192.168.1.50', ipDst: '192.168.1.9' }];
  assert.deepEqual(detectSecurityFindings({ linkRecords }).findings, []);
});

test('detects ARP conflicts (one IP, two MACs) and gratuitous ARP floods', () => {
  const conflict = [
    { arpOpcode: '2', arpSrcMac: 'aa:aa:aa:aa:aa:01', arpSrcIp: '192.168.1.1' },
    { arpOpcode: '2', arpSrcMac: 'AA:AA:AA:AA:AA:99', arpSrcIp: '192.168.1.1' },
  ];
  const result = detectSecurityFindings({ linkRecords: conflict });
  assert.equal(result.findings[0].detector, 'arp-spoofing');
  assert.equal(result.findings[0].severity, 'high');

  const flood = Array.from({ length: 12 }, () => ({ arpOpcode: '2', arpSrcMac: 'aa:aa:aa:aa:aa:05', arpSrcIp: '192.168.1.7', arpGratuitous: '1' }));
  assert.ok(detectSecurityFindings({ linkRecords: flood }).findings.some((f) => f.title === 'Gratuitous ARP flood'));
});

test('one MAC per IP in ARP is clean, and 0.0.0.0 probes are ignored', () => {
  const clean = [
    { arpOpcode: '2', arpSrcMac: 'aa:aa:aa:aa:aa:01', arpSrcIp: '192.168.1.1' },
    { arpOpcode: '1', arpSrcMac: 'aa:aa:aa:aa:aa:02', arpSrcIp: '0.0.0.0' },
    { arpOpcode: '1', arpSrcMac: 'aa:aa:aa:aa:aa:03', arpSrcIp: '0.0.0.0' },
  ];
  assert.deepEqual(detectSecurityFindings({ linkRecords: clean }).findings, []);
});

test('detects a second DHCP server, not a single one', () => {
  const one = [{ dhcpMsgType: '2', dhcpServerId: '192.168.1.1', ipSrc: '192.168.1.1' }, { dhcpMsgType: '5', dhcpServerId: '192.168.1.1', ipSrc: '192.168.1.1' }];
  assert.deepEqual(detectSecurityFindings({ linkRecords: one }).findings, []);
  const two = [...one, { dhcpMsgType: '2', dhcpServerId: '192.168.1.66', ipSrc: '192.168.1.66' }];
  assert.equal(detectSecurityFindings({ linkRecords: two }).findings[0].detector, 'rogue-dhcp');
});

test('detects a host answering LLMNR for many names from many askers', () => {
  const linkRecords = [];
  for (const [i, name] of ['fileserver', 'printer', 'wpad'].entries()) {
    linkRecords.push({ udpSrcPort: '5355', udpDstPort: '50000', ipSrc: '192.168.1.66', ipDst: `192.168.1.${20 + i}`, dnsQryName: name, dnsIsResponse: '1' });
  }
  const result = detectSecurityFindings({ linkRecords });
  assert.equal(result.findings[0].detector, 'name-resolution-poisoning');
  assert.equal(result.findings[0].evidence.protocol, 'LLMNR');
});

test('a single LLMNR answer for one name to one asker is not flagged', () => {
  const linkRecords = [{ udpSrcPort: '5355', udpDstPort: '50000', ipSrc: '192.168.1.9', ipDst: '192.168.1.20', dnsQryName: 'nas', dnsIsResponse: '1' }];
  assert.deepEqual(detectSecurityFindings({ linkRecords }).findings, []);
});

test('flags deprecated TLS versions and expired certificates; modern TLS is clean', () => {
  const linkRecords = [
    { ipSrc: '203.0.113.5', ipDst: '192.168.1.50', tlsHandshakeType: '2', tlsHandshakeVersion: '0x0301', frameTimeEpoch: String(T0) },
    { ipSrc: '203.0.113.6', ipDst: '192.168.1.50', tlsHandshakeType: '2', tlsHandshakeVersion: '0x0300', frameTimeEpoch: String(T0) },
    { ipSrc: '203.0.113.7', ipDst: '192.168.1.50', tlsHandshakeType: '11', tlsCertNotAfterEpoch: String(T0 - 86400 * 30), tlsSni: 'old.example', frameTimeEpoch: String(T0) },
    { ipSrc: '203.0.113.8', ipDst: '192.168.1.50', tlsHandshakeType: '2', tlsHandshakeVersion: '0x0303', frameTimeEpoch: String(T0) },
  ];
  const result = detectSecurityFindings({ linkRecords });
  assert.deepEqual(result.findings.map((f) => f.detector).sort(), ['expired-certificate', 'weak-tls', 'weak-tls']);
  assert.equal(result.findings.find((f) => f.evidence.version === 'SSL 3.0').severity, 'high');
});

test('blocklist matches IPs, and domains including subdomains, from a plain-text list', () => {
  const blocklist = parseBlocklist('# comment\n203.0.113.99\n*.evil.example\nbad.test\n');
  const ipRecords = [{ ipSrc: '192.168.1.50', ipDst: '203.0.113.99' }];
  const linkRecords = [
    { ipSrc: '192.168.1.51', ipDst: '8.8.8.8', dnsQryName: 'c2.evil.example' },
    { ipSrc: '192.168.1.52', ipDst: '8.8.8.8', dnsQryName: 'notbad.test.com' },
  ];
  const result = detectSecurityFindings({ ipRecords, linkRecords, blocklist });
  assert.deepEqual(result.findings.map((f) => f.evidence.indicator).sort(), ['203.0.113.99', 'evil.example']);
});

test('baseline diff flags a device with several new destinations, and only for known devices', () => {
  const ipRecords = ['1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4'].map((dst) => ({ ipSrc: '192.168.1.50', ipDst: dst }));
  const baselineProfile = { '192.168.1.50': ['1.1.1.1'] };
  const result = detectSecurityFindings({ ipRecords, baselineProfile });
  assert.equal(result.findings[0].detector, 'new-destinations');
  assert.equal(result.findings[0].evidence.newCount, 3);

  const unknownDevice = detectSecurityFindings({ ipRecords, baselineProfile: { '192.168.1.99': ['1.1.1.1'] } });
  assert.deepEqual(unknownDevice.findings, []);
  assert.deepEqual(result.destinationProfile['192.168.1.50'], ['1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4']);
});

test('an empty capture produces no findings and is not suspicious', () => {
  const result = detectSecurityFindings({});
  assert.deepEqual(result.findings, []);
  assert.equal(result.summary.suspicious, false);
});

test('findings are ordered most severe first', () => {
  const linkRecords = [
    { ipSrc: '192.168.1.50', ipDst: '8.8.8.8', dnsQryName: 'a.example.com', dnsQryType: '1' },
    { ipSrc: '192.168.1.50', ipDst: '1.1.1.1', dnsQryName: 'b.example.com', dnsQryType: '1' },
    { ipSrc: '192.168.1.50', ipDst: '192.168.1.9', ftpCommand: 'PASS' },
  ];
  const result = detectSecurityFindings({ linkRecords });
  assert.deepEqual(result.findings.map((f) => f.severity), ['high', 'low']);
});

test('shannonEntropy is zero for repeats and higher for random-looking strings', () => {
  assert.equal(shannonEntropy('aaaaaa'), 0);
  assert.ok(shannonEntropy('q9x2k7vb4m1zt8ncj3') > 3.5);
});
