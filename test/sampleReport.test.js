import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const page = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'site', 'sample-report.html');
const html = await fs.readFile(page, 'utf8');

test('sample report makes no external requests beyond netdoctor.e3d.ai and github.com/spacepacket1', () => {
  const urls = html.match(/https?:\/\/[^\s"'<>)]+/g) || [];
  for (const url of urls) {
    assert.match(url, /^https:\/\/(netdoctor\.e3d\.ai|github\.com\/spacepacket1)(\/|$)/, `unexpected URL: ${url}`);
  }
  assert.doesNotMatch(html, /<script|<link\b|<img\b|<iframe|@import|url\(/i);
});

test('sample report leaks no local paths or email addresses', () => {
  assert.equal(html.includes('/Users/'), false);
  assert.doesNotMatch(html, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
});

test('sample report carries the synthetic-data banner and the not-proof wording', () => {
  assert.match(html, /synthetic demo capture/i);
  assert.match(html, /not proof of compromise/i);
  assert.match(html, /Suspicious traffic/);
});
