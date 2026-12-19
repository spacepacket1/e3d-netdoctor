import { isLocalAddress } from './networkAddressUtils.js';

function deviceKey(addr, mac) {
  return mac ? `mac:${String(mac).toLowerCase()}` : `addr:${String(addr).toLowerCase()}`;
}

function hasMac(mac) {
  const text = String(mac ?? '').trim();
  return text !== '' && text !== '-';
}

export function anonymizeLocalIdentifiers(rows) {
  const pseudonyms = new Map();
  let nextIndex = 1;

  function pseudonymIndexFor(addr, mac) {
    const key = deviceKey(addr, mac);
    if (!pseudonyms.has(key)) {
      pseudonyms.set(key, nextIndex);
      nextIndex += 1;
    }
    return pseudonyms.get(key);
  }

  // Number local devices first, in first-seen order, so pseudonyms stay stable;
  // MACs that only ever appear beside a remote address (the gateway) come after.
  for (const row of rows || []) {
    if (isLocalAddress(row['Client Addr'])) pseudonymIndexFor(row['Client Addr'], row['Client MAC']);
    if (isLocalAddress(row['Server Addr'])) pseudonymIndexFor(row['Server Addr'], row['Server MAC']);
  }

  return (rows || []).map((row) => {
    const next = { ...row };
    const clientAddr = row['Client Addr'];
    const clientMac = row['Client MAC'];
    const serverAddr = row['Server Addr'];
    const serverMac = row['Server MAC'];

    if (isLocalAddress(clientAddr)) {
      const index = pseudonymIndexFor(clientAddr, clientMac);
      next['Client Addr'] = `local-device-${index}`;
      if (clientMac) next['Client MAC'] = `local-mac-${index}`;
    } else if (hasMac(clientMac)) {
      // A MAC beside a remote address is the local gateway/next hop, still a
      // local hardware identifier. Same MAC, same pseudonym as everywhere else.
      next['Client MAC'] = `local-mac-${pseudonymIndexFor(null, clientMac)}`;
    }
    if (isLocalAddress(serverAddr)) {
      const index = pseudonymIndexFor(serverAddr, serverMac);
      next['Server Addr'] = `local-device-${index}`;
      if (serverMac) next['Server MAC'] = `local-mac-${index}`;
    } else if (hasMac(serverMac)) {
      next['Server MAC'] = `local-mac-${pseudonymIndexFor(null, serverMac)}`;
    }

    return next;
  });
}

// Security findings carry local IPs, MACs, hostnames and domains in their
// rationale/evidence. A redacted report may be shared or minted publicly, so
// keep only what is safe: which detector fired, how severe, how sure, MITRE IDs.
export function redactSecurityFindings(security) {
  if (!security || !Array.isArray(security.findings)) return security;
  const counters = new Map();
  return {
    ...security,
    findings: security.findings.map((finding) => {
      const n = (counters.get(finding.detector) || 0) + 1;
      counters.set(finding.detector, n);
      return {
        id: `${finding.detector}#${n}`,
        detector: finding.detector,
        title: finding.title,
        severity: finding.severity,
        confidence: finding.confidence,
        mitre: finding.mitre || [],
        rationale: 'Details withheld because this report was generated with --redact.',
        evidence: {},
      };
    }),
    destinationProfile: undefined,
  };
}
