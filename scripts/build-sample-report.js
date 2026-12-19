// Regenerates site/sample-report.html from the synthetic demo capture.
// Run: npm run build:sample   (needs tshark). Re-run when detectors change.
//
// Redaction decision: `--redact` withholds all finding details (addresses,
// domains), which leaves only titles and makes the page uninformative. The
// capture is entirely synthetic (RFC1918 / TEST-NET-3 addresses, aa:aa:..
// MACs, public resolvers 8.8.8.8 and 1.1.1.1), so the un-redacted report is
// published, with the local capture path replaced.
import { execFile } from 'node:child_process';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const run = promisify(execFile);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pcap = path.join(root, 'fixtures', 'demo-attack.pcap');
const out = path.join(root, 'site', 'sample-report.html');

const BANNER = `<div style="background:#fff7e6;border-bottom:2px solid #f59e0b;color:#7c2d12;padding:14px 18px;font:14px/1.5 -apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif;text-align:center;"><strong>Sample report.</strong> This is a synthetic demo capture with simulated attack traffic; every address and name in it is made up. Findings are indicators worth investigating, not proof of compromise. <a href="https://netdoctor.e3d.ai/" style="color:#9a3412;">netdoctor.e3d.ai</a> &middot; <a href="https://github.com/spacepacket1/e3d-netdoctor" style="color:#9a3412;">source</a></div>`;

const { stdout: raw } = await run(
  process.execPath,
  [path.join(root, 'bin', 'e3d-netdoctor.js'), 'report', pcap, '--format', 'html', '--no-system-diagnostics', '--output', out],
  { cwd: root },
).then(() => ({ stdout: '' })).then(async () => ({ stdout: await readFile(out, 'utf8') }));

let html = raw.split(pcap).join('demo-attack.pcap (synthetic demo capture)');
html = html.replace(/(<body[^>]*>)/, `$1${BANNER}`)
  .replace('<title>e3d netdoctor report</title>', '<title>Sample report - e3d netdoctor (synthetic demo)</title>');
await writeFile(out, html);
console.log(`Wrote ${path.relative(root, out)} (${html.length} bytes)`);
