#!/usr/bin/env node
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { cpus } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

const root = fileURLToPath(new URL('../', import.meta.url));
const output = join(root, 'benchmarks/results/history-browser.json');
const { values } = parseArgs({ options: {
  quick: { type: 'boolean' }, write: { type: 'boolean' }, check: { type: 'boolean' },
} });
assert(Object.keys(values).length <= 1, 'Choose one of --quick, --write or --check.');
const count = values.quick ? 2 : 20;
const actions = ['first', 'duplicate', 'second', 'compare', 'trace'];

function summarize(samples) {
  assert.equal(samples.length, count);
  for (const sample of samples) {
    assert.deepEqual(Object.keys(sample).sort(), [...actions].sort());
    for (const key of actions) assert(Number.isFinite(sample[key]) && sample[key] >= 0, 'Invalid time for ' + key);
  }
  const summary = {};
  for (const key of actions) {
    const times = samples.map(s => s[key]).sort((a, b) => a - b);
    const mid = count / 2;
    summary[key] = { median: (times[mid - 1] + times[mid]) / 2,
      ...(!values.quick && { p95: times[Math.ceil(count * 0.95) - 1] }) };
  }
  return summary;
}

if (values.check) {
  const saved = JSON.parse(readFileSync(output, 'utf8'));
  const repair = JSON.parse(readFileSync(join(root, 'benchmarks/results/repair-browser-latency.json'), 'utf8'));
  assert.equal(saved.format, 'shear-history-browser-v1');
  assert.equal(saved.smoke, false);
  assert.equal(saved.count, count);
  assert.match(saved.build, /^[a-f0-9]{64}$/);
  assert.equal(repair.smoke, false);
  assert.equal(saved.build, repair.builds.after.sha256, 'History and repair benchmarks used different builds');
  assert.deepEqual(saved.summaryMs, summarize(saved.samplesMs));
  console.log('History benchmark checked 20 samples, five actions and the standalone build digest.');
  process.exit(0);
}

const requireWeb = createRequire(join(root, 'packages/web/package.json'));
const { chromium } = requireWeb('playwright-core');
const executablePath = process.env.CHROME_PATH || [
  ...[process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)'], process.env.LOCALAPPDATA]
    .filter(Boolean).map(dir => join(dir, 'Google/Chrome/Application/chrome.exe')),
  '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].find(path => existsSync(path));
assert(executablePath && existsSync(executablePath), 'Set CHROME_PATH to an installed Chrome executable.');

const file = join(root, 'packages/web/dist/Shear-repair.html');
const sha256 = () => createHash('sha256').update(readFileSync(file)).digest('hex');
const build = sha256();
const viewport = { width: 1440, height: 960 };

async function sample(browser) {
  const context = await browser.newContext({ viewport, offline: true, serviceWorkers: 'block', reducedMotion: 'reduce' });
  try {
    const page = await context.newPage();
    const errors = [];
    let workers = 0;
    page.on('worker', () => workers++);
    page.on('pageerror', e => errors.push(e.message));
    page.on('request', r => { if (/^https?:/.test(r.url())) errors.push(r.url()); });
    await page.goto(pathToFileURL(file).href);
    const result = page.locator('[data-testid=review-result][data-status=optimal]');
    await result.waitFor();
    assert.equal(workers, 1);
    const panel = page.locator('.rh-panel');
    const rows = panel.locator('tbody tr');
    const click = (name, selector, expected) => panel.getByRole('button', { name, exact: true })
      .evaluate((button, [selector, expected]) => new Promise((resolve, reject) => {
        const panel = button.closest('.rh-panel');
        const ready = () => {
          const el = panel.querySelector(selector);
          return el && el.textContent.includes(expected) && el.getClientRects().length;
        };
        if (button.disabled || ready()) throw new Error('Invalid initial state: ' + expected);
        const observer = new MutationObserver(() => {
          const error = panel.querySelector('[role=alert]');
          if (!error && !ready()) return;
          const elapsed = performance.now() - start;
          observer.disconnect();
          clearTimeout(timeout);
          if (error) reject(new Error(error.textContent));
          else resolve(elapsed);
        });
        observer.observe(panel, { childList: true, subtree: true, characterData: true, attributes: true });
        const timeout = setTimeout(() => {
          observer.disconnect();
          reject(new Error('Timeout: ' + expected));
        }, 15000);
        const start = performance.now();
        button.click();
      }), [selector, expected]);
    const record = text => click('Record review', '[role=status]', text);
    const first = await record('Review #1 verified and recorded.');
    assert.equal(workers, 2);
    assert.equal(await rows.count(), 1);
    const duplicate = await record('Review #1 already recorded.');
    assert.equal(await rows.count(), 1);
    await page.getByLabel('Example', { exact: true }).selectOption('tie');
    await result.getByRole('button', { name: 'Alternative' }).waitFor();
    const second = await record('Review #2 verified and recorded.');
    assert.equal(await rows.count(), 2);
    assert.match(await rows.first().innerText(), /^#2 /);
    const compare = await click('Compare reviews', '[aria-label="Review differences"]', 'Same manifest · Contract changed');
    assert(await panel.locator('[aria-label="Review differences"] li').count() > 0);
    const trace = await click('Trace review #1', '[aria-label="Review connections"] li', '');
    assert(await panel.locator('[aria-label="Review connections"] li').count() > 0);
    assert.equal(await panel.locator('[aria-label="Review connections"] h3').innerText(), 'Connections for review #1');
    assert.equal(workers, 2);
    assert.deepEqual(errors, []);
    return { first, duplicate, second, compare, trace };
  } finally {
    await context.close();
  }
}

const browser = await chromium.launch({ executablePath, headless: true, args: ['--disable-background-networking'] });
const samples = [];
try {
  for (let i = 0; i < count; i++) samples.push(await sample(browser));
} finally {
  await browser.close();
}
assert.equal(build, sha256());
const summary = summarize(samples);
const report = { format: 'shear-history-browser-v1', smoke: !!values.quick, count, build,
  environment: { chrome: browser.version(), playwright: requireWeb('playwright-core/package.json').version,
    node: process.version, platform: process.platform, arch: process.arch, cpu: cpus()[0]?.model, viewport },
  summaryMs: summary, samplesMs: samples };
const json = JSON.stringify(report, null, 2) + '\n';
if (values.write) writeFileSync(output, json);
process.stdout.write(json);
