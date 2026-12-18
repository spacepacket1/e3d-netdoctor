import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';

import {
  DEFAULT_MAX_READ_PACKETS,
  DEFAULT_PARSE_TIMEOUT_MS,
  TSHARK_INSTALL_HINT,
} from './vendor/localPcapParse.js';

// Second tshark pass for the security detectors. The main pass filters to `ip`
// and so never sees ARP; this one selects the protocols the detectors need.
//
// PRIVACY: credential-bearing fields (http.authbasic, ftp.request.arg,
// telnet.data, form values) are NEVER requested, or are reduced to a presence
// flag in sanitizeSecurityRecord() before anything leaves this module.

export const SECURITY_DISPLAY_FILTER = [
  'arp',
  'dhcp',
  'dns',
  'llmnr', // LLMNR is its own protocol name in tshark, though it reuses dns.* fields
  'nbns',
  'tls.handshake',
  'ftp.request',
  'telnet',
  'http.authbasic',
  'urlencoded-form',
].join(' || ');

// [tshark field, raw property]
export const SECURITY_FIELD_DEFINITIONS = [
  ['frame.time_epoch', 'frameTimeEpoch'],
  ['eth.src', 'ethSrc'],
  ['ip.src', 'ipSrc'],
  ['ip.dst', 'ipDst'],
  ['tcp.dstport', 'tcpDstPort'],
  ['udp.srcport', 'udpSrcPort'],
  ['udp.dstport', 'udpDstPort'],
  ['arp.opcode', 'arpOpcode'],
  ['arp.src.hw_mac', 'arpSrcMac'],
  ['arp.src.proto_ipv4', 'arpSrcIp'],
  ['arp.isgratuitous', 'arpGratuitous'],
  ['dhcp.option.dhcp', 'dhcpMsgType'],
  ['dhcp.option.dhcp_server_id', 'dhcpServerId'],
  ['dns.qry.name', 'dnsQryName'],
  ['dns.qry.type', 'dnsQryType'],
  ['dns.flags.response', 'dnsIsResponse'],
  ['nbns.name', 'nbnsName'],
  ['nbns.flags.response', 'nbnsIsResponse'],
  ['tls.handshake.type', 'tlsHandshakeType'],
  ['tls.handshake.version', 'tlsHandshakeVersion'],
  ['tls.handshake.extensions_server_name', 'tlsSni'],
  ['x509af.utcTime', 'tlsCertTimes'],
  ['tls.handshake.certificate_length', 'tlsCertLengths'],
  ['x509sat.uTF8String', 'tlsCertNamesUtf8'],
  ['x509sat.printableString', 'tlsCertNamesPrintable'],
  ['ftp.request.command', 'ftpCommand'],
  ['telnet.data', 'telnetData'],
  ['http.authbasic', 'httpAuthBasic'],
  ['urlencoded-form.key', 'formKeys'],
];

const PASSWORD_KEY = /(^|[^a-z])(pass(word|wd|phrase)?|pwd)([^a-z]|$)/i;

function firstValue(value) {
  return String(value || '').split('|')[0].trim();
}

function parseCertNotAfterEpoch(times) {
  // x509af.utcTime lists the leaf certificate's notBefore then notAfter first.
  // tshark prints e.g. "2021-01-01 00:00:00 (UTC)"; make the zone explicit so
  // JavaScript does not read it as local time.
  const parts = String(times || '').split('|');
  if (parts.length < 2) return '';
  const iso = parts[1].trim().replace(/\.\d+/, '').replace(/\s*\(UTC\)\s*$/, 'Z').replace(' ', 'T');
  const parsed = Date.parse(iso);
  return Number.isFinite(parsed) ? String(parsed / 1000) : '';
}

// A certificate lists its issuer's name attributes, then its subject's. For a
// self-signed cert the two halves are identical. Applied only when the server
// sent exactly one certificate; anything ambiguous is NOT flagged.
function isSelfSigned(lengths, ...nameLists) {
  const certCount = String(lengths || '').split('|').filter(Boolean).length;
  if (certCount !== 1) return false;
  const lists = nameLists.map((list) => String(list || '').split('|').filter(Boolean)).filter((list) => list.length > 0);
  if (lists.length === 0) return false;
  return lists.every((list) => {
    if (list.length % 2 !== 0) return false;
    const half = list.length / 2;
    return list.slice(0, half).join('\u0000') === list.slice(half).join('\u0000');
  });
}

// Raw tshark row -> the detector's record. Secrets are reduced to flags here.
export function sanitizeSecurityRecord(raw) {
  const record = {
    frameTimeEpoch: firstValue(raw.frameTimeEpoch),
    ethSrc: firstValue(raw.ethSrc),
    ipSrc: firstValue(raw.ipSrc),
    ipDst: firstValue(raw.ipDst),
    tcpDstPort: firstValue(raw.tcpDstPort),
    udpSrcPort: firstValue(raw.udpSrcPort),
    udpDstPort: firstValue(raw.udpDstPort),
    arpOpcode: firstValue(raw.arpOpcode),
    arpSrcMac: firstValue(raw.arpSrcMac),
    arpSrcIp: firstValue(raw.arpSrcIp),
    arpGratuitous: firstValue(raw.arpGratuitous),
    dhcpMsgType: firstValue(raw.dhcpMsgType),
    dhcpServerId: firstValue(raw.dhcpServerId),
    dnsQryName: firstValue(raw.dnsQryName),
    dnsQryType: firstValue(raw.dnsQryType),
    dnsIsResponse: firstValue(raw.dnsIsResponse) || firstValue(raw.nbnsIsResponse),
    nbnsName: firstValue(raw.nbnsName),
    tlsHandshakeType: String(raw.tlsHandshakeType || '').split('|').includes('2') ? '2' : firstValue(raw.tlsHandshakeType),
    tlsHandshakeVersion: firstValue(raw.tlsHandshakeVersion),
    tlsSni: firstValue(raw.tlsSni),
    tlsCertNotAfterEpoch: parseCertNotAfterEpoch(raw.tlsCertTimes),
    tlsCertSelfSigned: isSelfSigned(raw.tlsCertLengths, raw.tlsCertNamesUtf8, raw.tlsCertNamesPrintable) ? '1' : '',
    ftpCommand: firstValue(raw.ftpCommand).toUpperCase(),
    // presence flags only -- the values themselves are discarded
    telnetData: String(raw.telnetData || '').trim() ? '1' : '',
    httpAuthBasic: String(raw.httpAuthBasic || '').trim() ? '1' : '',
    httpPasswordField: PASSWORD_KEY.test(String(raw.formKeys || '')) ? '1' : '',
  };
  return record;
}

function buildArgs(filePath, maxReadPackets) {
  const args = ['-n', '-r', filePath, '-c', String(maxReadPackets), '-T', 'fields'];
  for (const [field] of SECURITY_FIELD_DEFINITIONS) args.push('-e', field);
  args.push('-E', 'separator=\t', '-E', 'occurrence=a', '-E', 'aggregator=|', '-Y', SECURITY_DISPLAY_FILTER);
  return args;
}

export async function runTsharkSecurityFields(filePath, opts = {}) {
  const maxReadPackets = Number.isFinite(opts.maxReadPackets) ? opts.maxReadPackets : DEFAULT_MAX_READ_PACKETS;
  const timeoutMs = Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : DEFAULT_PARSE_TIMEOUT_MS;

  return await new Promise((resolve, reject) => {
    const child = spawn('tshark', buildArgs(filePath, maxReadPackets), { stdio: ['ignore', 'pipe', 'pipe'] });
    const records = [];
    let stderr = '';
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGTERM'); }, timeoutMs);

    child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
    createInterface({ input: child.stdout }).on('line', (line) => {
      const values = line.split('\t');
      const raw = {};
      SECURITY_FIELD_DEFINITIONS.forEach(([, property], index) => { raw[property] = values[index] || ''; });
      records.push(sanitizeSecurityRecord(raw));
    });
    child.on('error', (error) => {
      clearTimeout(timer);
      reject(new Error(error?.code === 'ENOENT' ? `tshark is not installed or not on PATH. ${TSHARK_INSTALL_HINT}` : String(error?.message || error)));
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (timedOut) return reject(new Error(`security pass timed out after ${timeoutMs} ms`));
      if (code !== 0) return reject(new Error(stderr.trim() || `tshark exited with status ${code}`));
      resolve(records);
    });
  });
}
