#!/usr/bin/env node
// After npm run build, run npm run test:repair-browser [-- --screenshots].
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const web = join(root, 'packages/web');
const dist = join(web, 'dist');
const cli = join(root, 'packages/cli/dist/index.js');
const { chromium } = createRequire(join(web, 'package.json'))('playwright-core');
const origin = 'https://shear.test';
const standalone = process.argv.includes('--offline');
const executablePath = process.env.CHROME_PATH || [
  ...[process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)'], process.env.LOCALAPPDATA]
    .filter(Boolean).map(dir => join(dir, 'Google/Chrome/Application/chrome.exe')),
  '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].find(path => existsSync(path));
assert(executablePath && existsSync(executablePath), 'Set CHROME_PATH to an installed Chrome or Chromium executable.');
assert(existsSync(join(dist, 'index.html')) && existsSync(cli), 'Run npm run build before the browser test.');

async function serveBuild(route) {
  const url = new URL(route.request().url());
  if (url.origin !== origin || route.request().method() !== 'GET') return route.abort();
  const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
  if (!/^(?:assets\/)?[\w.-]+\.[\w]+$/.test(name)) return route.abort();
  const path = join(dist, name);
  return existsSync(path) ? route.fulfill({ path }) : route.fulfill({ status: 404 });
}

async function download(page, button) {
  const [file] = await Promise.all([page.waitForEvent('download'), button.click()]);
  assert.equal(await file.failure(), null);
  return readFileSync(await file.path());
}

function verifyBytes(manifest, contract, receipt, candidate) {
  const dir = mkdtempSync(join(tmpdir(), 'shear-browser-'));
  try {
    const files = ['manifest.yaml', 'contract.json', 'receipt.json', 'candidate.yaml'].map(name => join(dir, name));
    [manifest, contract, receipt, candidate].forEach((value, i) => writeFileSync(files[i], value));
    const command = JSON.parse(receipt).format === 'shear-rbac-review-v1' ? 'verify-rbac-review' : 'verify-rbac-repair';
    const verify = expected => {
      const run = spawnSync(process.execPath, [cli, command, ...files, '--require-optimal'], {
        encoding: 'utf8', timeout: 30_000, windowsHide: true,
      });
      if (run.error) throw run.error;
      assert.equal(run.status, expected, run.stderr || run.stdout);
      return JSON.parse(run.stdout);
    };
    const result = verify(0);
    assert.equal(result.valid, true);
    assert.equal(result.candidateCompared, true);
    assert.equal(result.optimalCandidate, true);
    writeFileSync(files[3], '\n', { flag: 'a' });
    const changed = verify(2);
    assert.equal(changed.valid, false);
    assert.match(changed.errors.join(' '), /candidate manifest differs/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function exercise(browser, width) {
  const context = await browser.newContext({
    viewport: { width, height: width === 390 ? 844 : 960 },
    offline: true, serviceWorkers: 'block', acceptDownloads: true, reducedMotion: 'reduce',
  });
  const page = await context.newPage();
  const errors = [];
  const workers = [];
  page.on('worker', worker => workers.push(worker));
  page.on('pageerror', error => errors.push(error.message));
  page.setDefaultTimeout(10_000);
  const requests = [];
  if (standalone) page.on('request', request => {
    if (/^https?:/.test(request.url())) requests.push(request.url());
  });
  else await page.route('**/*', serveBuild);
  const button = name => page.getByRole('button', { name, exact: true });
  const example = page.getByLabel('Example', { exact: true });
  const manifest = page.getByLabel('Manifest YAML', { exact: true });
  const contract = page.getByLabel('Contract JSON', { exact: true });
  const result = page.getByTestId('review-result');
  const replayPassed = page.getByText('Replay passed', { exact: false });
  const run = button('Review changes');
  const yaml = button('Download YAML');
  const receipt = button('Receipt');
  const replay = button('Replay proof');
  const contents = page.getByRole('region', { name: 'Candidate contents' });
  async function checkPreview(bytes) {
    await button('Full file').click();
    assert.equal(await contents.textContent(), bytes.toString('utf8'));
    await button('Show diff').click();
    assert.notEqual(await contents.textContent(), bytes.toString('utf8'));
  }
  async function checkLayout(state) {
    const dimensions = await page.evaluate(() => [document.documentElement.clientWidth, document.documentElement.scrollWidth]);
    assert.equal(dimensions[0], width, state);
    assert.ok(dimensions[1] <= width + 1, `${state}: content ${dimensions[1]}px exceeds ${width}px`);
    if (process.argv.includes('--screenshots')) {
      await page.screenshot({
        path: join(root, '.demo-capture/repair', `${width}-${state}.png`), fullPage: true, animations: 'disabled',
      });
    }
  }
  async function checkResult(name, status = 'optimal', screenshot = name) {
    await page.locator(`[data-testid="review-result"][data-status="${status}"]`).waitFor();
    assert.equal(await example.inputValue(), name);
    await checkLayout(screenshot);
  }
  async function noCandidate(controls = [yaml, replay, receipt]) {
    for (const control of controls) {
      assert.ok(!await control.isVisible() || await control.isDisabled(), 'A stale candidate is actionable');
    }
  }
  async function checkReplay() {
    await replay.click();
    await replayPassed.waitFor();
  }
  try {
    await page.goto(standalone ? pathToFileURL(join(dist, 'Shear-repair.html')).href : `${origin}/#/repair`);
    await page.getByRole('heading', { name: 'Review RBAC changes', level: 1 }).waitFor();
    await checkResult('split');
    assert.match(await result.innerText(), /\b1 optimal set\b/);
    const split = page.getByLabel('Allow rule splitting at cost 1');
    await split.uncheck();
    await checkResult('split', 'infeasible', 'no-splits');
    await noCandidate([yaml]);
    await split.check();
    await checkResult('split');
    await result.locator('.rr-impact summary').first().click();
    await result.locator('.rr-impact[open] code').filter({
      hasText: 'release-bot · get payments/configmaps/release-info',
    }).first().waitFor();
    await checkReplay();
    assert.equal(workers.length, 1, 'Contract edits and proof replay should reuse the idle worker');

    // Cancel in the first microtask that sees the busy UI, even if the
    // current fixture would finish before a second Playwright round trip.
    const terminated = workers[0].waitForEvent('close', { timeout: 10_000 });
    await page.evaluate(() => new Promise((resolve, reject) => {
      const actions = document.querySelector('.rr-actions');
      const observer = new MutationObserver(() => {
        const cancel = actions.querySelector('button');
        if (cancel?.textContent.trim() !== 'Cancel') return;
        observer.disconnect();
        clearTimeout(timeout);
        cancel.click();
        resolve();
      });
      const timeout = setTimeout(() => reject(new Error('Cancel was unavailable')), 5000);
      observer.observe(actions, { subtree: true, childList: true, characterData: true });
      actions.querySelector('button').click();
    }));
    await terminated;
    await run.waitFor();
    await result.waitFor({ state: 'hidden' });
    await noCandidate();
    await run.click();
    await checkResult('split');
    assert.equal(workers.length, 2, 'The next job needs a fresh worker after cancellation');

    await button('Compare access').click();
    const proposed = page.getByLabel('Proposed YAML', { exact: true });
    const changeReport = page.getByTestId('comparison');
    await page.locator('[data-testid=comparison][data-status=pass]').waitFor();
    const valid = await proposed.inputValue();
    const change = JSON.parse(await download(page, button('Download comparison')));
    assert.equal(change.status, 'pass');
    assert.equal(change.decisions.length, 4);
    assert.equal(change.removedForbidden.length, 1);
    await checkLayout('compare');
    await proposed.fill(valid.replace('verbs: [ get ]', 'verbs: [ get, list ]'));
    await changeReport.waitFor({state: 'hidden'});
    await button('Check proposal').click();
    await page.locator('[data-testid=comparison][data-status=fail]').waitFor();
    const regression = JSON.parse(await download(page, button('Download comparison')));
    assert.ok(regression.added.some(q => q.verb === 'list'));
    await checkLayout('compare-failed');
    await button('Contract').click();
    const original = await contract.inputValue();
    await contract.fill('{');
    await result.waitFor({ state: 'hidden' });
    await replayPassed.waitFor({ state: 'hidden' });
    await noCandidate();
    await run.click();
    await page.getByRole('alert').waitFor();
    await noCandidate();
    await checkLayout('invalid');
    await contract.fill(original);
    await button('Manifest').click();
    await manifest.fill('# Local review\n' + await manifest.inputValue());
    await run.click();
    await checkResult('split', 'optimal', 'edited');
    await page.getByRole('alert').waitFor({ state: 'hidden' });
    // A textarea normalizes line endings for display. Worker reuse must
    // still distinguish the original file bytes, including CRLF.
    const crlf = '# Uploaded file\r\n' + (await manifest.inputValue()).replaceAll('\n', '\r\n');
    await page.locator('.rr-editor input[type=file]').first().setInputFiles({
      name: 'access.yaml', mimeType: 'application/yaml', buffer: Buffer.from(crlf),
    });
    await result.waitFor({ state: 'hidden' });
    await page.waitForFunction(() => document.querySelector('textarea').value.startsWith('# Uploaded file'));
    await run.click();
    await checkResult('split');
    const exact = JSON.parse(await download(page, receipt));
    assert.equal(exact.sourceDigest, 'sha256:' + createHash('sha256').update(crlf).digest('hex'));
    await checkReplay();
    assert.equal(workers.length, 2, 'Manifest replacement should clear the idle session without restarting Chrome workers');

    await example.selectOption('conflict');
    await checkResult('conflict', 'infeasible');
    // Infeasibility can have a valid proof but can never yield a YAML candidate.
    await noCandidate([yaml]);
    await checkReplay();
    assert.match(await replayPassed.innerText(), /infeasibility verified/i);
    await example.selectOption('release');
    await checkResult('release');
    await example.selectOption('tie');
    await checkResult('tie');
    const protect = page.getByLabel('Keep all other supported access');
    await protect.check();
    await checkResult('tie', 'optimal', 'preserve-all');
    assert.match(await result.innerText(), /\b1 optimal set\b/);
    await protect.uncheck();
    await checkResult('tie');
    await button('Manifest').click();
    const source = await manifest.inputValue();
    await button('Contract').click();
    const intent = await contract.inputValue();
    await checkReplay();
    const first = await download(page, yaml);
    await checkPreview(first);
    const firstReceipt = await download(page, receipt);
    await result.getByText('Verification details', { exact: true }).click();
    const report = await download(page, button('Download full review'));
    const review = JSON.parse(report);
    assert.equal(review.format, 'shear-rbac-review-v1');
    assert.ok(BigInt(review.choices.count) >= 2n);
    assert.deepEqual(review.bundle, JSON.parse(firstReceipt));
    await button('Alternative').click();
    await replayPassed.waitFor({ state: 'hidden' });
    await checkReplay();
    const other = await download(page, yaml);
    await checkPreview(other);
    const otherReceipt = await download(page, receipt);
    assert.deepEqual(review.alternative, JSON.parse(otherReceipt));
    assert.notDeepEqual(first, other, 'Selecting an alternative must change the downloaded YAML');
    assert.notDeepEqual(firstReceipt, otherReceipt, 'The receipt should follow the selected candidate');
    await checkLayout('alternative');
    await page.getByText('Verify a saved receipt', { exact: true }).click();
    const upload = (name, buffer) => ({ name, buffer, mimeType: 'application/octet-stream' });
    await page.getByLabel('Receipt or full review').setInputFiles(upload('review.json', report));
    const candidateInput = page.getByLabel('Candidate YAML', { exact: true });
    await candidateInput.setInputFiles(upload('candidate.yaml', first));
    await button('Verify files').click();
    await page.getByText('Choices recomputed.', { exact: false }).waitFor();
    await candidateInput.setInputFiles(upload('candidate.yaml', Buffer.concat([first, Buffer.from('\n')])));
    await button('Verify files').click();
    await page.getByRole('alert').waitFor();
    assert.match(await page.getByRole('alert').innerText(), /Candidate bytes differ/);
    if (width === 1440) {
      verifyBytes(source, intent, firstReceipt, first);
      verifyBytes(source, intent, otherReceipt, other);
      verifyBytes(source, intent, report, first);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(requests, [], 'Standalone review issued a network request');
    console.log(`PASS repair ${width}px: split, editing, validation, conflict, release, alternate, replay, downloads`);
  } catch (error) {
    console.error(`Repair test failed at ${width}px`, errors, (await page.locator('body').innerText()).slice(0, 1500));
    throw error;
  } finally {
    await context.close();
  }
}

const browser = await chromium.launch({ executablePath, headless: true, args: ['--disable-background-networking'] });
try {
  for (const width of [1440, 390]) await exercise(browser, width);
  console.log('PASS CLI verification of both browser candidates and rejection after a one-byte change');
} finally {
  await browser.close();
}
