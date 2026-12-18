// Deterministic, rule-based security detectors over a short packet capture.
//
// Pure functions: they take already-parsed packet records (see
// tsharkExtendedFields.js for the IP records and tsharkSecurityFields.js for
// the link/application records) and return findings with their evidence and
// reasoning shown. No network access, no AI, no randomness.
//
// Findings never contain credential values (passwords, usernames, tokens) --
// only the fact that a cleartext credential exchange was observed.
//
// Every finding: { id, detector, title, severity, confidence, mitre, rationale, evidence }
//   severity   - 'high' | 'medium' | 'low'   (how bad if true)
//   confidence - 'High' | 'Medium' | 'Low'   (how sure we are, on a short capture)

import { isLocalAddress } from './networkAddressUtils.js';

export const SECURITY_DEFAULTS = {
  scanMinUnanswered: 20,
  scanMinPortsOneHost: 15,
  scanMinHostsOnePort: 15,
  fanoutMinPeers: 5,
  beaconMinIntervals: 5,
  beaconMaxJitter: 0.15, // coefficient of variation of connection intervals
  beaconMinIntervalSeconds: 1,
  dnsMinUniqueSubdomains: 15,
  dnsEntropyThreshold: 3.5,
  dnsLongLabel: 40,
  dnsTxtQueryThreshold: 10,
  arpGratuitousFlood: 10,
  llmnrMinNames: 2,
  maxEvidenceItems: 8,
};

// Coarse rule -> technique mapping. Not inferred; a rule either maps or it doesn't.
export const MITRE = {
  portScan: ['T1046'], // Network Service Discovery
  lateralFanout: ['T1021', 'T1046'], // Remote Services
  beaconing: ['T1071', 'T1573'], // Application Layer Protocol
  dnsTunneling: ['T1071.004', 'T1048.003'], // DNS; Exfil over unencrypted non-C2 protocol
  cleartextCreds: ['T1040', 'T1552'], // Network Sniffing; Unsecured Credentials
  arpSpoof: ['T1557.002'], // ARP Cache Poisoning
  rogueDhcp: ['T1557.003'], // DHCP Spoofing
  llmnrPoison: ['T1557.001'], // LLMNR/NBT-NS Poisoning
  weakTls: ['T1040'],
  badCert: ['T1557'],
  blocklist: ['T1071'],
  newDestination: [],
};

const SEVERITY_ORDER = { high: 3, medium: 2, low: 1 };

const FANOUT_PORTS = {
  22: 'SSH',
  135: 'MSRPC',
  139: 'NetBIOS-SSN',
  445: 'SMB',
  3389: 'RDP',
  5985: 'WinRM',
  5986: 'WinRM-TLS',
};

// ---------------------------------------------------------------- helpers

function text(value) {
  return String(value ?? '').trim();
}

function toBool(value) {
  const normalized = text(value).toLowerCase();
  return normalized === '1' || normalized === 'true';
}

function toFloat(value) {
  const raw = text(value);
  if (!raw) return null;
  const number = Number(raw);
  return Number.isFinite(number) ? number : null;
}

function toPort(...values) {
  for (const value of values) {
    const number = Number(text(value));
    if (Number.isInteger(number) && number > 0) return number;
  }
  return null;
}

function cap(list, limit) {
  return list.slice(0, limit);
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? '' : 's'}`;
}

function makeFinding(fields) {
  return { evidence: {}, mitre: [], ...fields };
}

function isSynOnly(record) {
  return toBool(record.tcpSyn) && !toBool(record.tcpAck);
}

function isSynAck(record) {
  return toBool(record.tcpSyn) && toBool(record.tcpAck);
}

export function shannonEntropy(value) {
  const input = String(value || '');
  if (!input) return 0;
  const counts = new Map();
  for (const char of input) counts.set(char, (counts.get(char) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// ------------------------------------------------- connection-attempt model

// Collapse raw packets into connection attempts: one entry per SYN (no ACK)
// with whether any SYN-ACK came back for that src/dst/ports tuple.
function collectConnectionAttempts(ipRecords) {
  const answered = new Set();
  for (const record of ipRecords) {
    if (isSynAck(record)) {
      // Reply travels dst -> src, so the original tuple is reversed.
      answered.add(`${record.ipDst}|${record.ipSrc}|${record.tcpDstPort}|${record.tcpSrcPort}`);
    }
  }

  const attempts = [];
  for (const record of ipRecords) {
    if (!isSynOnly(record)) continue;
    const dstPort = toPort(record.tcpDstPort);
    if (!record.ipSrc || !record.ipDst || !dstPort) continue;
    attempts.push({
      src: record.ipSrc,
      mac: text(record.ethSrc).toLowerCase() || null,
      dst: record.ipDst,
      dstPort,
      time: toFloat(record.frameTimeEpoch),
      answered: answered.has(`${record.ipSrc}|${record.ipDst}|${record.tcpSrcPort}|${record.tcpDstPort}`),
    });
  }
  return attempts;
}

// ------------------------------------------------------------------- scans

export function detectScans(attempts, opts) {
  const findings = [];
  const bySource = new Map();
  for (const attempt of attempts) {
    if (!bySource.has(attempt.src)) bySource.set(attempt.src, []);
    bySource.get(attempt.src).push(attempt);
  }

  for (const [src, list] of bySource) {
    const unanswered = list.filter((attempt) => !attempt.answered);
    if (unanswered.length < opts.scanMinUnanswered) continue;

    const portsByHost = new Map();
    const hostsByPort = new Map();
    for (const attempt of list) {
      if (!portsByHost.has(attempt.dst)) portsByHost.set(attempt.dst, new Set());
      portsByHost.get(attempt.dst).add(attempt.dstPort);
      if (!hostsByPort.has(attempt.dstPort)) hostsByPort.set(attempt.dstPort, new Set());
      hostsByPort.get(attempt.dstPort).add(attempt.dst);
    }

    const [topHost, topHostPorts] = [...portsByHost.entries()].sort((a, b) => b[1].size - a[1].size)[0];
    const [topPort, topPortHosts] = [...hostsByPort.entries()].sort((a, b) => b[1].size - a[1].size)[0];
    const unansweredPct = Math.round((unanswered.length / list.length) * 100);

    if (topHostPorts.size >= opts.scanMinPortsOneHost) {
      findings.push(makeFinding({
        id: `port-scan:${src}->${topHost}`,
        detector: 'port-scan',
        title: 'Port scan',
        severity: isLocalAddress(src) ? 'high' : 'medium',
        confidence: unansweredPct >= 70 ? 'High' : 'Medium',
        mitre: MITRE.portScan,
        rationale: `${src} sent SYNs to ${plural(topHostPorts.size, 'distinct port')} on ${topHost}; ${unanswered.length} of ${list.length} connection attempts (${unansweredPct}%) got no SYN-ACK.`,
        evidence: { source: src, target: topHost, ports: cap([...topHostPorts].sort((a, b) => a - b), opts.maxEvidenceItems), attempts: list.length, unanswered: unanswered.length },
      }));
    } else if (topPortHosts.size >= opts.scanMinHostsOnePort) {
      findings.push(makeFinding({
        id: `host-sweep:${src}:${topPort}`,
        detector: 'host-sweep',
        title: 'Host sweep',
        severity: isLocalAddress(src) ? 'high' : 'medium',
        confidence: unansweredPct >= 70 ? 'High' : 'Medium',
        mitre: MITRE.portScan,
        rationale: `${src} probed port ${topPort} on ${plural(topPortHosts.size, 'distinct host')}; ${unanswered.length} of ${list.length} connection attempts (${unansweredPct}%) got no SYN-ACK.`,
        evidence: { source: src, port: topPort, hosts: cap([...topPortHosts].sort(), opts.maxEvidenceItems), attempts: list.length, unanswered: unanswered.length },
      }));
    }
  }
  return findings;
}

// ---------------------------------------------------------- lateral movement

export function detectLateralFanout(attempts, opts) {
  const findings = [];
  const groups = new Map(); // `${src}|${port}` -> Set(dst)
  for (const attempt of attempts) {
    if (!FANOUT_PORTS[attempt.dstPort]) continue;
    if (!isLocalAddress(attempt.src) || !isLocalAddress(attempt.dst)) continue;
    const key = `${attempt.src}|${attempt.dstPort}`;
    if (!groups.has(key)) groups.set(key, new Set());
    groups.get(key).add(attempt.dst);
  }

  for (const [key, peers] of groups) {
    if (peers.size < opts.fanoutMinPeers) continue;
    const [src, portText] = key.split('|');
    const port = Number(portText);
    findings.push(makeFinding({
      id: `lateral-fanout:${src}:${port}`,
      detector: 'lateral-fanout',
      title: `Internal ${FANOUT_PORTS[port]} fan-out`,
      severity: 'high',
      confidence: peers.size >= opts.fanoutMinPeers * 2 ? 'High' : 'Medium',
      mitre: MITRE.lateralFanout,
      rationale: `${src} opened ${FANOUT_PORTS[port]} (port ${port}) connections to ${plural(peers.size, 'distinct internal host')}. Admin tooling does this, but so does lateral movement.`,
      evidence: { source: src, port, service: FANOUT_PORTS[port], peers: cap([...peers].sort(), opts.maxEvidenceItems), peerCount: peers.size },
    }));
  }
  return findings;
}

// ---------------------------------------------------------------- beaconing

export function detectBeaconing(attempts, opts) {
  const findings = [];
  const groups = new Map(); // src|dst|port -> times
  for (const attempt of attempts) {
    if (attempt.time === null || isLocalAddress(attempt.dst)) continue;
    const key = `${attempt.src}|${attempt.dst}|${attempt.dstPort}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(attempt.time);
  }

  for (const [key, times] of groups) {
    if (times.length < opts.beaconMinIntervals + 1) continue;
    times.sort((a, b) => a - b);
    const intervals = [];
    for (let i = 1; i < times.length; i += 1) intervals.push(times[i] - times[i - 1]);
    const mean = intervals.reduce((sum, value) => sum + value, 0) / intervals.length;
    if (mean < opts.beaconMinIntervalSeconds) continue; // bursts, not beacons
    const variance = intervals.reduce((sum, value) => sum + (value - mean) ** 2, 0) / intervals.length;
    const jitter = Math.sqrt(variance) / mean;
    if (jitter > opts.beaconMaxJitter) continue;

    const [src, dst, port] = key.split('|');
    findings.push(makeFinding({
      id: `beaconing:${src}->${dst}:${port}`,
      detector: 'beaconing',
      title: 'Possible beaconing',
      severity: 'medium',
      confidence: 'Low', // a short capture can never confirm periodicity
      mitre: MITRE.beaconing,
      rationale: `${src} opened ${times.length} connections to ${dst}:${port} about every ${mean.toFixed(1)}s (jitter ${(jitter * 100).toFixed(0)}%). Regular timing like this is typical of C2 check-ins, but also of polling apps and keepalives; a short capture cannot tell them apart.`,
      evidence: { source: src, destination: dst, port: Number(port), connections: times.length, meanIntervalSeconds: Number(mean.toFixed(2)), jitter: Number(jitter.toFixed(3)) },
    }));
  }
  return findings;
}

// ----------------------------------------------------------------------- DNS

function splitDomain(name) {
  const labels = text(name).toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (labels.length < 2) return null;
  return { parent: labels.slice(-2).join('.'), sub: labels.slice(0, -2) };
}

export function detectDnsAnomalies(linkRecords, opts) {
  const findings = [];
  const queries = linkRecords.filter((r) => text(r.dnsQryName) && !toBool(r.dnsIsResponse));

  // Tunneling shape: MANY unique, high-entropy subdomains under one parent.
  // Entropy alone is not used (CDN hostnames are high-entropy); volume is required.
  const byParent = new Map();
  for (const query of queries) {
    const parts = splitDomain(query.dnsQryName);
    if (!parts || parts.sub.length === 0) continue;
    const sub = parts.sub.join('.');
    if (!byParent.has(parts.parent)) byParent.set(parts.parent, { subs: new Set(), clients: new Set(), longLabel: false });
    const entry = byParent.get(parts.parent);
    entry.subs.add(sub);
    entry.clients.add(query.ipSrc);
    if (parts.sub.some((label) => label.length >= opts.dnsLongLabel)) entry.longLabel = true;
  }
  for (const [parent, entry] of byParent) {
    if (entry.subs.size < opts.dnsMinUniqueSubdomains) continue;
    const entropies = [...entry.subs].map((sub) => shannonEntropy(sub.replace(/\./g, '')));
    const avg = entropies.reduce((sum, value) => sum + value, 0) / entropies.length;
    if (avg < opts.dnsEntropyThreshold && !entry.longLabel) continue;
    findings.push(makeFinding({
      id: `dns-tunnel:${parent}`,
      detector: 'dns-tunneling',
      title: 'DNS tunneling pattern',
      severity: 'medium',
      confidence: 'Low',
      mitre: MITRE.dnsTunneling,
      rationale: `${plural(entry.subs.size, 'unique subdomain')} under ${parent} with average entropy ${avg.toFixed(2)} bits/char${entry.longLabel ? ' and very long labels' : ''}. Looks like data encoded into DNS names; CDNs and anti-abuse services can look similar.`,
      evidence: { parentDomain: parent, uniqueSubdomains: entry.subs.size, averageEntropy: Number(avg.toFixed(2)), clients: cap([...entry.clients].sort(), opts.maxEvidenceItems) },
    }));
  }

  // Unusual TXT/NULL query volume from one client (common tunnel carrier).
  const carrierByClient = new Map();
  for (const query of queries) {
    const type = text(query.dnsQryType);
    if (type !== '16' && type !== '10') continue; // TXT, NULL
    carrierByClient.set(query.ipSrc, (carrierByClient.get(query.ipSrc) || 0) + 1);
  }
  for (const [client, count] of carrierByClient) {
    if (count < opts.dnsTxtQueryThreshold) continue;
    findings.push(makeFinding({
      id: `dns-txt:${client}`,
      detector: 'dns-txt-volume',
      title: 'Heavy DNS TXT/NULL querying',
      severity: 'low',
      confidence: 'Low',
      mitre: MITRE.dnsTunneling,
      rationale: `${client} sent ${count} TXT/NULL DNS queries. Legitimate in some mail/anti-spam lookups, but also a common DNS-tunnel carrier.`,
      evidence: { client, queries: count },
    }));
  }

  // Device resolving through more than one external resolver.
  const resolversByClient = new Map();
  for (const query of queries) {
    if (!isLocalAddress(query.ipSrc) || isLocalAddress(query.ipDst)) continue;
    if (!resolversByClient.has(query.ipSrc)) resolversByClient.set(query.ipSrc, new Set());
    resolversByClient.get(query.ipSrc).add(query.ipDst);
  }
  for (const [client, resolvers] of resolversByClient) {
    if (resolvers.size < 2) continue;
    findings.push(makeFinding({
      id: `dns-resolvers:${client}`,
      detector: 'dns-resolver-bypass',
      title: 'Device using multiple external DNS resolvers',
      severity: 'low',
      confidence: 'Low',
      mitre: [],
      rationale: `${client} sent DNS queries directly to ${plural(resolvers.size, 'external resolver')} (${[...resolvers].sort().join(', ')}) instead of a local one. Can indicate DNS hijack or malware using its own resolver; also normal for browsers with DoH-style fallbacks.`,
      evidence: { client, resolvers: [...resolvers].sort() },
    }));
  }
  return findings;
}

// -------------------------------------------------------------- cleartext

export function detectCleartextCredentials(linkRecords) {
  const findings = [];
  const seen = new Set();
  const add = (protocol, record, rationaleDetail) => {
    const key = `${protocol}|${record.ipSrc}|${record.ipDst}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(makeFinding({
      id: `cleartext:${protocol}:${record.ipSrc}->${record.ipDst}`,
      detector: 'cleartext-credentials',
      title: `Cleartext credentials over ${protocol}`,
      severity: 'high',
      confidence: 'High',
      mitre: MITRE.cleartextCreds,
      rationale: `${record.ipSrc} sent ${rationaleDetail} to ${record.ipDst} unencrypted. Anyone on the path can read it. (Credential values are deliberately not recorded here.)`,
      evidence: { client: record.ipSrc, server: record.ipDst, protocol },
    }));
  };

  for (const record of linkRecords) {
    const ftpCommand = text(record.ftpCommand).toUpperCase();
    if (ftpCommand === 'PASS') add('FTP', record, 'an FTP password');
    if (toBool(record.telnetData) || text(record.telnetData)) {
      if (toPort(record.tcpDstPort) === 23) add('Telnet', record, 'a Telnet session (all keystrokes, including logins, are plaintext)');
    }
    if (text(record.httpAuthBasic)) add('HTTP Basic auth', record, 'an HTTP Basic Authorization header');
    if (toBool(record.httpPasswordField)) add('HTTP form', record, 'an HTTP request body containing a password-style form field');
  }
  return findings;
}

// ------------------------------------------------------------ link layer

export function detectArpSpoofing(linkRecords, opts) {
  const findings = [];
  const ipToMacs = new Map();
  const gratuitousByMac = new Map();

  for (const record of linkRecords) {
    if (!text(record.arpOpcode)) continue;
    const mac = text(record.arpSrcMac).toLowerCase();
    const ip = text(record.arpSrcIp);
    if (!mac || !ip || ip === '0.0.0.0') continue;
    if (!ipToMacs.has(ip)) ipToMacs.set(ip, new Map());
    ipToMacs.get(ip).set(mac, (ipToMacs.get(ip).get(mac) || 0) + 1);
    if (toBool(record.arpGratuitous)) gratuitousByMac.set(mac, (gratuitousByMac.get(mac) || 0) + 1);
  }

  for (const [ip, macs] of ipToMacs) {
    if (macs.size < 2) continue;
    findings.push(makeFinding({
      id: `arp-conflict:${ip}`,
      detector: 'arp-spoofing',
      title: 'ARP spoofing: one IP claimed by multiple MACs',
      severity: 'high',
      confidence: 'High',
      mitre: MITRE.arpSpoof,
      rationale: `${ip} was announced by ${macs.size} different MAC addresses (${[...macs.keys()].sort().join(', ')}). Two devices answering for one IP is the signature of ARP cache poisoning (or a duplicate-IP misconfiguration / failover pair).`,
      evidence: { ip, macs: [...macs.entries()].map(([mac, packets]) => ({ mac, packets })) },
    }));
  }

  for (const [mac, count] of gratuitousByMac) {
    if (count < opts.arpGratuitousFlood) continue;
    findings.push(makeFinding({
      id: `arp-gratuitous:${mac}`,
      detector: 'arp-spoofing',
      title: 'Gratuitous ARP flood',
      severity: 'medium',
      confidence: 'Medium',
      mitre: MITRE.arpSpoof,
      rationale: `${mac} sent ${count} gratuitous ARP packets. Repeated unsolicited ARP replies are how ARP poisoning tools keep victims' caches overwritten.`,
      evidence: { mac, gratuitousArps: count },
    }));
  }
  return findings;
}

export function detectRogueDhcp(linkRecords) {
  const servers = new Map(); // server identity -> { mac, packets }
  for (const record of linkRecords) {
    const msgType = text(record.dhcpMsgType);
    if (msgType !== '2' && msgType !== '5') continue; // Offer, ACK
    const id = text(record.dhcpServerId) || text(record.ipSrc);
    if (!id) continue;
    const entry = servers.get(id) || { mac: text(record.ethSrc).toLowerCase() || null, packets: 0 };
    entry.packets += 1;
    servers.set(id, entry);
  }
  if (servers.size < 2) return [];
  return [makeFinding({
    id: 'rogue-dhcp',
    detector: 'rogue-dhcp',
    title: 'Multiple DHCP servers',
    severity: 'high',
    confidence: 'High',
    mitre: MITRE.rogueDhcp,
    rationale: `${plural(servers.size, 'different DHCP server')} answered (${[...servers.keys()].sort().join(', ')}). A network normally has one; a second can hand out a malicious gateway or DNS server (or be a legitimate redundant pair).`,
    evidence: { servers: [...servers.entries()].map(([server, info]) => ({ server, ...info })) },
  })];
}

export function detectNameResolutionPoisoning(linkRecords, opts) {
  const names = new Map(); // responder ip -> { names:Set, askers:Set, protocol }
  const queriers = new Map(); // name -> Set(asker) (best effort)
  for (const record of linkRecords) {
    const port = toPort(record.udpSrcPort, record.udpDstPort);
    const srcPort = toPort(record.udpSrcPort);
    const dstPort = toPort(record.udpDstPort);
    const protocol = (srcPort === 5355 || dstPort === 5355) ? 'LLMNR'
      : (srcPort === 137 || dstPort === 137) ? 'NBT-NS' : null;
    if (!protocol || !port) continue;
    const name = text(record.dnsQryName || record.nbnsName);
    if (toBool(record.dnsIsResponse)) {
      const key = `${protocol}|${record.ipSrc}`;
      const entry = names.get(key) || { protocol, responder: record.ipSrc, names: new Set(), askers: new Set() };
      if (name) entry.names.add(name);
      if (record.ipDst) entry.askers.add(record.ipDst);
      names.set(key, entry);
    } else if (name) {
      if (!queriers.has(name)) queriers.set(name, new Set());
      queriers.get(name).add(record.ipSrc);
    }
  }

  const findings = [];
  for (const entry of names.values()) {
    if (entry.names.size < opts.llmnrMinNames || entry.askers.size < 2) continue;
    findings.push(makeFinding({
      id: `name-poison:${entry.protocol}:${entry.responder}`,
      detector: 'name-resolution-poisoning',
      title: `Possible ${entry.protocol} poisoning`,
      severity: 'high',
      confidence: 'Medium',
      mitre: MITRE.llmnrPoison,
      rationale: `${entry.responder} answered ${entry.protocol} queries for ${plural(entry.names.size, 'name')} from ${plural(entry.askers.size, 'different host')}. A host that claims to be every name asked is how Responder-style attacks capture credential hashes. A real file server answering for its own name would only cover one name.`,
      evidence: { responder: entry.responder, protocol: entry.protocol, names: cap([...entry.names].sort(), opts.maxEvidenceItems), askers: cap([...entry.askers].sort(), opts.maxEvidenceItems) },
    }));
  }
  return findings;
}

// -------------------------------------------------------------------- TLS

const TLS_VERSION_NAMES = { '0x0300': 'SSL 3.0', '0x0301': 'TLS 1.0', '0x0302': 'TLS 1.1' };

function parseTlsVersion(value) {
  const raw = text(value).toLowerCase();
  if (!raw) return null;
  const hex = raw.startsWith('0x') ? raw : `0x${Number(raw).toString(16).padStart(4, '0')}`;
  return hex;
}

export function detectTlsProblems(linkRecords, captureEndEpoch) {
  const findings = [];
  const weak = new Map(); // server|version -> info
  const expired = new Map();
  const selfSigned = new Map();

  for (const record of linkRecords) {
    if (text(record.tlsHandshakeType) === '2') { // ServerHello: the negotiated version
      const hex = parseTlsVersion(record.tlsHandshakeVersion);
      if (hex && TLS_VERSION_NAMES[hex]) {
        const key = `${record.ipSrc}|${hex}`;
        const entry = weak.get(key) || { server: record.ipSrc, client: record.ipDst, version: TLS_VERSION_NAMES[hex], count: 0 };
        entry.count += 1;
        weak.set(key, entry);
      }
    }
    const sni = text(record.tlsSni);
    const notAfter = toFloat(record.tlsCertNotAfterEpoch);
    if (notAfter !== null && captureEndEpoch && notAfter < captureEndEpoch) {
      expired.set(`${record.ipSrc}|${notAfter}`, { server: record.ipSrc, sni: sni || null, expiredOn: new Date(notAfter * 1000).toISOString().slice(0, 10) });
    }
    if (toBool(record.tlsCertSelfSigned)) {
      selfSigned.set(record.ipSrc, { server: record.ipSrc, sni: sni || null });
    }
  }

  for (const entry of weak.values()) {
    findings.push(makeFinding({
      id: `weak-tls:${entry.server}:${entry.version}`,
      detector: 'weak-tls',
      title: `Deprecated protocol ${entry.version}`,
      severity: entry.version === 'SSL 3.0' ? 'high' : 'medium',
      confidence: 'High',
      mitre: MITRE.weakTls,
      rationale: `${entry.server} negotiated ${entry.version} with ${entry.client}. These versions have known downgrade/decryption attacks and are deprecated.`,
      evidence: { server: entry.server, version: entry.version, handshakes: entry.count },
    }));
  }
  for (const entry of expired.values()) {
    findings.push(makeFinding({
      id: `expired-cert:${entry.server}`,
      detector: 'expired-certificate',
      title: 'Expired TLS certificate',
      severity: 'medium',
      confidence: 'High',
      mitre: MITRE.badCert,
      rationale: `${entry.server}${entry.sni ? ` (${entry.sni})` : ''} presented a certificate that expired on ${entry.expiredOn}. Usually neglect, occasionally an interception proxy or a forgotten service.`,
      evidence: entry,
    }));
  }
  for (const entry of selfSigned.values()) {
    findings.push(makeFinding({
      id: `self-signed:${entry.server}`,
      detector: 'self-signed-certificate',
      title: 'Self-signed TLS certificate',
      severity: 'low',
      confidence: 'Medium',
      mitre: MITRE.badCert,
      rationale: `${entry.server}${entry.sni ? ` (${entry.sni})` : ''} presented a self-signed certificate. Common on internal devices; on a public destination it can be a man-in-the-middle or malware C2.`,
      evidence: entry,
    }));
  }
  return findings;
}

// ------------------------------------------------------- blocklist / baseline

// blocklist: { ips: Set<string>, domains: Set<string> } from parseBlocklist().
export function parseBlocklist(textContent) {
  const ips = new Set();
  const domains = new Set();
  for (const rawLine of String(textContent || '').split(/\r?\n/)) {
    const line = rawLine.replace(/#.*/, '').trim().toLowerCase();
    if (!line) continue;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(line) || line.includes(':')) ips.add(line);
    else domains.add(line.replace(/^\*?\./, '').replace(/\.$/, ''));
  }
  return { ips, domains };
}

function domainMatches(name, domains) {
  const labels = text(name).toLowerCase().replace(/\.$/, '').split('.');
  for (let i = 0; i < labels.length; i += 1) {
    if (domains.has(labels.slice(i).join('.'))) return labels.slice(i).join('.');
  }
  return null;
}

export function detectBlocklistHits(ipRecords, linkRecords, blocklist, opts) {
  if (!blocklist || (!blocklist.ips?.size && !blocklist.domains?.size)) return [];
  const hits = new Map(); // indicator -> { kind, clients:Set }
  const note = (indicator, kind, client) => {
    const key = `${kind}|${indicator}`;
    if (!hits.has(key)) hits.set(key, { indicator, kind, clients: new Set() });
    if (client) hits.get(key).clients.add(client);
  };

  for (const record of ipRecords) {
    if (blocklist.ips.has(text(record.ipDst))) note(record.ipDst, 'ip', record.ipSrc);
    if (blocklist.ips.has(text(record.ipSrc))) note(record.ipSrc, 'ip', record.ipDst);
  }
  for (const record of linkRecords) {
    for (const name of [record.dnsQryName, record.tlsSni]) {
      const matched = domainMatches(name, blocklist.domains);
      if (matched) note(matched, 'domain', record.ipSrc);
    }
  }

  return [...hits.values()].map((hit) => makeFinding({
    id: `blocklist:${hit.kind}:${hit.indicator}`,
    detector: 'blocklist',
    title: `Known-bad ${hit.kind} contacted`,
    severity: 'high',
    confidence: 'High',
    mitre: MITRE.blocklist,
    rationale: `${hit.indicator} is on your blocklist and was contacted by ${[...hit.clients].sort().join(', ') || 'a local host'}.`,
    evidence: { indicator: hit.indicator, kind: hit.kind, clients: cap([...hit.clients].sort(), opts.maxEvidenceItems) },
  }));
}

// Per-device external destinations, suitable for saving as a baseline.
export function buildDestinationProfile(ipRecords) {
  const profile = {};
  for (const record of ipRecords) {
    const src = text(record.ipSrc);
    const dst = text(record.ipDst);
    if (!src || !dst || !isLocalAddress(src) || isLocalAddress(dst)) continue;
    if (!profile[src]) profile[src] = new Set();
    profile[src].add(dst);
  }
  return Object.fromEntries(Object.entries(profile).map(([device, set]) => [device, [...set].sort()]));
}

export function detectNewDestinations(currentProfile, baselineProfile, opts) {
  if (!baselineProfile || typeof baselineProfile !== 'object') return [];
  const findings = [];
  for (const [device, destinations] of Object.entries(currentProfile)) {
    const known = baselineProfile[device];
    if (!Array.isArray(known)) continue; // device not in baseline: nothing to compare
    const knownSet = new Set(known);
    const fresh = destinations.filter((dst) => !knownSet.has(dst));
    if (fresh.length < 3) continue;
    findings.push(makeFinding({
      id: `new-destinations:${device}`,
      detector: 'new-destinations',
      title: 'Device contacting destinations not in baseline',
      severity: 'low',
      confidence: 'Low',
      mitre: MITRE.newDestination,
      rationale: `${device} contacted ${fresh.length} external addresses that were absent from the baseline capture (${destinations.length} total this run). New destinations are normal (CDNs rotate); a sudden burst of them from one device is worth a look.`,
      evidence: { device, newCount: fresh.length, sample: cap(fresh, opts.maxEvidenceItems) },
    }));
  }
  return findings;
}

// --------------------------------------------------------------- orchestrator

function sortFindings(findings) {
  return [...findings].sort((a, b) => (
    SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
    || a.id.localeCompare(b.id)
  ));
}

export function detectSecurityFindings({ ipRecords = [], linkRecords = [], blocklist = null, baselineProfile = null, options = {} } = {}) {
  const opts = { ...SECURITY_DEFAULTS, ...options };
  const attempts = collectConnectionAttempts(ipRecords);

  const captureEnd = Math.max(0, ...[...ipRecords, ...linkRecords].map((r) => toFloat(r.frameTimeEpoch) || 0));
  const destinationProfile = buildDestinationProfile(ipRecords);

  const findings = sortFindings([
    ...detectScans(attempts, opts),
    ...detectLateralFanout(attempts, opts),
    ...detectBeaconing(attempts, opts),
    ...detectDnsAnomalies(linkRecords, opts),
    ...detectCleartextCredentials(linkRecords),
    ...detectArpSpoofing(linkRecords, opts),
    ...detectRogueDhcp(linkRecords),
    ...detectNameResolutionPoisoning(linkRecords, opts),
    ...detectTlsProblems(linkRecords, captureEnd || null),
    ...detectBlocklistHits(ipRecords, linkRecords, blocklist, opts),
    ...detectNewDestinations(destinationProfile, baselineProfile, opts),
  ]);

  const counts = { high: 0, medium: 0, low: 0 };
  for (const finding of findings) counts[finding.severity] += 1;

  return {
    findings,
    summary: {
      total: findings.length,
      bySeverity: counts,
      suspicious: findings.some((f) => f.severity === 'high'),
    },
    destinationProfile,
  };
}
