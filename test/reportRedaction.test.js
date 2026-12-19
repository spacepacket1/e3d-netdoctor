import assert from 'node:assert/strict';
import { test } from 'node:test';

import { anonymizeLocalIdentifiers } from '../src/reportRedaction.js';

function createRow(overrides = {}) {
  return {
    'Client Addr': '192.168.1.10',
    'Client MAC': 'aa:aa:aa:aa:aa:aa',
    'Client Port': '40000',
    'Server Addr': '93.184.216.34',
    'Server MAC': 'bb:bb:bb:bb:bb:bb',
    'Server Port': '443',
    Packets: 10,
    Protocol: 'tcp',
    ...overrides,
  };
}

test('anonymizeLocalIdentifiers replaces the local side and leaves the external side untouched', () => {
  const [row] = anonymizeLocalIdentifiers([createRow()]);
  assert.equal(row['Client Addr'], 'local-device-1');
  assert.equal(row['Client MAC'], 'local-mac-1');
  assert.equal(row['Server Addr'], '93.184.216.34');
  // The external side's address stays; its MAC is the local gateway's, so it is masked.
  assert.equal(row['Server MAC'], 'local-mac-2');
  assert.equal(row['Client Port'], '40000');
  assert.equal(row.Protocol, 'tcp');
});

test('anonymizeLocalIdentifiers gives the same real device the same pseudonym across rows', () => {
  const rows = anonymizeLocalIdentifiers([
    createRow({ 'Server Addr': '8.8.8.8' }),
    createRow({ 'Server Addr': '1.1.1.1' }),
  ]);
  assert.equal(rows[0]['Client Addr'], 'local-device-1');
  assert.equal(rows[1]['Client Addr'], 'local-device-1');
});

test('anonymizeLocalIdentifiers assigns distinct pseudonyms to distinct devices in first-seen order', () => {
  const rows = anonymizeLocalIdentifiers([
    createRow({ 'Client Addr': '192.168.1.10', 'Client MAC': 'aa:aa:aa:aa:aa:aa' }),
    createRow({ 'Client Addr': '192.168.1.20', 'Client MAC': 'cc:cc:cc:cc:cc:cc' }),
    createRow({ 'Client Addr': '192.168.1.10', 'Client MAC': 'aa:aa:aa:aa:aa:aa' }),
  ]);
  assert.equal(rows[0]['Client Addr'], 'local-device-1');
  assert.equal(rows[1]['Client Addr'], 'local-device-2');
  assert.equal(rows[2]['Client Addr'], 'local-device-1');
});

test('anonymizeLocalIdentifiers leaves a row with no local side unchanged', () => {
  const [row] = anonymizeLocalIdentifiers([createRow({ 'Client Addr': '8.8.8.8', 'Client MAC': null })]);
  assert.equal(row['Client Addr'], '8.8.8.8');
  assert.equal(row['Server Addr'], '93.184.216.34');
});

test('anonymizeLocalIdentifiers pseudonymizes both sides of a LAN-to-LAN row as distinct devices', () => {
  const [row] = anonymizeLocalIdentifiers([createRow({ 'Server Addr': '192.168.1.20', 'Server MAC': 'cc:cc:cc:cc:cc:cc' })]);
  assert.equal(row['Client Addr'], 'local-device-1');
  assert.equal(row['Server Addr'], 'local-device-2');
});

test('anonymizeLocalIdentifiers does not mutate the input rows', () => {
  const original = createRow();
  anonymizeLocalIdentifiers([original]);
  assert.equal(original['Client Addr'], '192.168.1.10');
  assert.equal(original['Client MAC'], 'aa:aa:aa:aa:aa:aa');
});

test('anonymizeLocalIdentifiers masks a MAC that sits beside a remote address (the gateway)', () => {
  const rows = anonymizeLocalIdentifiers([
    createRow({ 'Client Addr': '1.1.1.1', 'Client MAC': 'aa:aa:aa:aa:aa:01', 'Server Addr': '8.8.8.8', 'Server MAC': 'aa:aa:aa:aa:aa:02' }),
    createRow({ 'Client Addr': '192.168.1.1', 'Client MAC': 'aa:aa:aa:aa:aa:01', 'Server Addr': '93.184.216.34', 'Server MAC': 'aa:aa:aa:aa:aa:01' }),
  ]);
  const serialized = JSON.stringify(rows);
  assert.ok(!/([0-9a-f]{2}:){5}[0-9a-f]{2}/i.test(serialized), `a MAC survived redaction: ${serialized}`);
  // The same hardware address keeps one pseudonym whether it is seen beside a local or remote address.
  assert.equal(rows[0]['Client MAC'], rows[1]['Client MAC']);
  assert.equal(rows[1]['Client MAC'], rows[1]['Server MAC']);
  // Local devices keep their first-seen numbering; unrelated gateway MACs are numbered after them.
  assert.equal(rows[1]['Client Addr'], 'local-device-1');
  assert.notEqual(rows[0]['Server MAC'], rows[0]['Client MAC']);
});

test('anonymizeLocalIdentifiers leaves empty and placeholder MACs alone', () => {
  const [row] = anonymizeLocalIdentifiers([createRow({ 'Client Addr': '8.8.8.8', 'Client MAC': '', 'Server Addr': '93.184.216.34', 'Server MAC': '-' })]);
  assert.equal(row['Client MAC'], '');
  assert.equal(row['Server MAC'], '-');
});
