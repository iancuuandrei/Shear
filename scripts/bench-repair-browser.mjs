#!/usr/bin/env node
// Paired measurements of the saved and current offline builds. Run after building both.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { cpus } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

const root = fileURLToPath(new URL('../', import.meta.url));
const requireWeb = createRequire(join(root, 'packages/web/package.json'));
const { chromium } = requireWeb('playwright-core');
const { values } = parseArgs({ options: { quick: { type: 'boolean' }, write: { type: 'boolean' } } });
assert(!(values.quick && values.write), 'Smoke samples cannot replace the recorded benchmark.');
const count = values.quick ? 2 : 20;
const executablePath = process.env.CHROME_PATH || [
  ...[process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)'], process.env.LOCALAPPDATA]
    .filter(Boolean).map(dir => join(dir, 'Google/Chrome/Application/chrome.exe')),
  '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].find(path => existsSync(path));
assert(executablePath && existsSync(executablePath), 'Set CHROME_PATH to an installed Chrome or Chromium executable.');
const sha256 = value => createHash('sha256').update(value).digest('hex');
function describe(path) {
  const contents = readFileSync(join(root, path));
  return { path, bytes: contents.length, sha256: sha256(contents) };
}
const builds = {
  before: describe('dist/latency-before/web/Shear-repair.html'),
  after: describe('packages/web/dist/Shear-repair.html'),
};
if (!values.quick) assert.notEqual(builds.before.sha256, builds.after.sha256, 'The two builds are identical.');

// Same real mixed-resource policy and preservation contract as the CLI fixture.
const ingress = describe('benchmarks/corpora/cncf-production/ingress-nginx.yaml');
const lease = {
  serviceAccount: { namespace: 'ingress-nginx', name: 'ingress-nginx' },
  namespace: 'ingress-nginx', apiGroup: 'coordination.k8s.io', resource: 'leases', name: 'ingress-nginx-leader',
};
const contract = JSON.stringify({
  version: 1, scope: 'supplied-kubernetes-rbac', preserveOtherSupportedAccess: true,
  forbidden: [{ ...lease, verb: 'update' }], required: [{ ...lease, verb: 'get' }],
}, null, 2);

// Use the browser clock, excluding Playwright transport, locator polling, and fixture entry.
// The second frame approximates presentation: one paint opportunity has elapsed.
function installTimer() {
  window.measureReview = (label, selector) => new Promise((resolve, reject) => {
    const previous = document.querySelector(selector);
    const button = label && Array.from(document.querySelectorAll('button'))
      .find(b => b.textContent.trim() === label && !b.disabled && b.getClientRects().length);
    if (label && !button) throw new Error('Missing button: ' + label);
    const observer = new MutationObserver(() => {
      const error = document.querySelector('[role=alert]');
      const element = document.querySelector(selector);
      if (!error && (!element || element === previous || !element.getClientRects().length)) return;
      observer.disconnect();
      clearTimeout(timer);
      if (error) return reject(new Error(error.textContent));
      const domMs = performance.now() - start;
      requestAnimationFrame(() => requestAnimationFrame(() => {
        const paintMs = performance.now() - start;
        if (!element.isConnected || !element.getClientRects().length) return reject(new Error('Result disappeared'));
        resolve({ domMs, paintMs });
      }));
    });
    const timer = setTimeout(() => {
      observer.disconnect();
      reject(new Error('No fresh result: ' + selector));
    }, 20_000);
    observer.observe(document, { subtree: true, childList: true, attributes: true });
    const start = button ? performance.now() : 0;
    button?.click();
  });
  window.initialReview = window.measureReview(null, '[data-testid=review-result][data-status=optimal]');
}

const viewport = { width: 1440, height: 960 };
async function sample(browser, build) {
  const context = await browser.newContext({ viewport, offline: true, serviceWorkers: 'block', reducedMotion: 'reduce' });
  try {
    const page = await context.newPage();
    const failures = [];
    page.on('pageerror', e => failures.push(e.message));
    page.on('request', request => {
      if (/^https?:/.test(request.url())) failures.push('Network request: ' + request.url());
    });
    page.setDefaultTimeout(15_000);
    await page.addInitScript(installTimer);
    await page.goto(pathToFileURL(join(root, build.path)).href);
    const timings = { cold: await page.evaluate(() => window.initialReview) };
    const click = name => page.getByRole('button', { name, exact: true }).click();
    const measure = (name, selector) => page.evaluate(([label, target]) =>
      window.measureReview(label, target), [name, selector]);
    const optimal = '[data-testid=review-result][data-status=optimal]';
    const result = page.locator(optimal);
    const assertOptimal = async () => {
      assert.match(await result.innerText(), /Minimum cost verified/);
      assert.match(await result.innerText(), /\b1 optimal set\b/);
    };
    const identities = {};
    async function interactions(fixture) {
      await assertOptimal();
      timings[fixture + 'Review'] = await measure('Review changes', optimal);
      await assertOptimal();
      const digests = await result.locator('.rr-proof dd').allTextContents();
      identities[fixture] = digests.slice(1, 4);
      assert.equal(identities[fixture].length, 3);
      for (const digest of identities[fixture]) assert.match(digest, /^sha256:[a-f0-9]{64}$/);
      timings[fixture + 'Replay'] = await measure('Replay proof', '.is-verified');
      assert.match(await page.locator('.is-verified').innerText(), /Replay passed.*Minimum cost verified/);
      timings[fixture + 'Compare'] = await measure('Compare access', '[data-testid=comparison][data-status=pass]');
      assert.match(await page.getByTestId('comparison').innerText(), /Proposal meets the contract/);
    }
    await interactions('split');
    // Reset the first proposal outside the timed interval so the second
    // comparison is not blocked by a replace-proposal confirmation.
    await click('Manifest');
    await click('Reset example');
    await result.waitFor();
    // Load the bytes from disk via the real uploader. A textarea fill would normalize CRLF.
    const file = page.locator('.rr-editor input[type=file]').first();
    await file.setInputFiles(join(root, ingress.path));
    const expected = readFileSync(join(root, ingress.path), 'utf8').replace(/\r\n?/g, '\n');
    await page.waitForFunction(value => document.querySelector('textarea').value === value, expected);
    await click('Contract');
    await page.getByLabel('Contract JSON').fill(contract);
    await click('Manifest');
    timings.ingressFirstReview = await measure('Review changes', optimal);
    await interactions('ingress');
    assert.deepEqual(identities.ingress.slice(0, 2), ['sha256:' + ingress.sha256, 'sha256:' + sha256(contract)]);
    assert.deepEqual(failures, []);
    return { identities, timings };
  } finally {
    await context.close();
  }
}

function distribution(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const quantile = p => Number(sorted[Math.ceil(sorted.length * p) - 1].toFixed(2));
  return { p50: quantile(0.5), p95: quantile(0.95) };
}
const browser = await chromium.launch({ executablePath, headless: true, args: ['--disable-background-networking'] });
const pairs = [];
let identities;
try {
  for (let i = 0; i < count; i++) {
    const order = i % 2 ? ['after', 'before'] : ['before', 'after'];
    const pair = { order };
    for (const key of order) {
      const result = await sample(browser, builds[key]);
      identities ??= result.identities;
      assert.deepEqual(result.identities, identities, 'Source, contract or candidate changed across samples');
      pair[key] = result.timings;
    }
    pairs.push(pair);
    console.error(`Chrome pair ${i + 1}/${count} passed`);
  }
} finally {
  await browser.close();
}
const summary = {};
for (const name of Object.keys(pairs[0].before)) {
  summary[name] = {};
  for (const metric of ['domMs', 'paintMs']) {
    const before = pairs.map(pair => pair.before[name][metric]);
    const after = pairs.map(pair => pair.after[name][metric]);
    summary[name][metric] = {
      before: distribution(before), after: distribution(after),
      pairedSavedMs: distribution(before.map((value, i) => value - after[i])),
    };
  }
}
const report = {
  format: 'shear-repair-browser-latency-v1', generatedAt: new Date().toISOString(), smoke: !!values.quick,
  environment: {
    chrome: browser.version(), playwright: requireWeb('playwright-core/package.json').version,
    node: process.version, platform: process.platform, arch: process.arch, cpu: cpus()[0]?.model, viewport,
  },
  method: {
    samples: count, order: 'Alternating before/after in one headless browser, fresh offline context per file.',
    start: 'Cold starts at navigation time, excluding browser launch. Other timings start at DOM button click.',
    end: 'DOM is a new visible verdict. Paint is a two-frame proxy after that verdict, not display hardware timing.',
    fixtures: 'Default split example, then a vendored ingress-nginx manifest with a preservation contract. File selection and typing excluded.',
    metrics: 'Milliseconds, nearest-rank percentiles. Positive paired savings mean the current build was faster.',
  },
  builds, ingress, contract: JSON.parse(contract), sourceContractCandidateDigests: identities, summary, pairs,
};
const json = JSON.stringify(report, null, 2) + '\n';
if (values.write) writeFileSync(join(root, 'benchmarks/results/repair-browser-latency.json'), json);
process.stdout.write(json);
