#!/usr/bin/env node
// Exercise the real packaged graph worker over file:// and the built repair route.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const dist = join(root, 'packages/web/dist');
const { chromium } = createRequire(join(root, 'packages/web/package.json'))('playwright-core');
const executablePath = process.env.CHROME_PATH || [
  ...[process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)'], process.env.LOCALAPPDATA]
    .filter(Boolean).map(dir => join(dir, 'Google/Chrome/Application/chrome.exe')),
  '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].find(path => existsSync(path));
assert(executablePath && existsSync(executablePath), 'Set CHROME_PATH to an installed Chrome or Chromium executable.');
const origin = 'https://shear.test';

async function exercise(browser, offline, width) {
  const context = await browser.newContext({
    viewport: { width, height: 900 }, offline: true, serviceWorkers: 'block', reducedMotion: 'reduce',
  });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  const failures = [];
  const workers = [];
  const requests = [];
  page.on('worker', worker => workers.push(worker));
  page.on('pageerror', e => failures.push(e.message));
  page.on('request', request => {
    if (/^https?:/.test(request.url())) requests.push(request.url());
  });
  if (!offline) await context.route('**/*', route => {
    const url = new URL(route.request().url());
    const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    if (url.origin !== origin || !/^(?:assets\/)?[\w.-]+\.[\w]+$/.test(file)) return route.abort();
    return route.fulfill({ path: join(dist, file) });
  });
  const panel = page.getByRole('region', { name: 'Review history', exact: true });
  const rows = panel.locator('tbody tr');
  const button = name => page.getByRole('button', { name, exact: true });
  const save = button('Record review');
  const compare = button('Compare reviews');
  const differences = panel.getByRole('region', { name: 'Review differences' });
  const trace = panel.getByRole('region', { name: 'Review connections' });
  const result = page.locator('[data-testid=review-result][data-status=optimal]');
  async function record(n) {
    await save.click();
    await panel.getByText(`Review #${n} verified and recorded.`, { exact: true }).waitFor();
    assert.equal(await rows.count(), n);
    assert.match(await rows.first().innerText(), new RegExp('^#' + n + ' '));
  }
  async function checkLayout(state) {
    const actual = await page.evaluate(() => document.documentElement.scrollWidth);
    assert.ok(actual <= width + 1, `${state} overflow at ${width}px: ${actual}px`);
    if (process.argv.includes('--screenshots')) await panel.screenshot({
      path: join(root, '.demo-capture/repair', `history-${width}-${state}.png`), animations: 'disabled',
    });
  }
  try {
    await page.goto(offline ? pathToFileURL(join(dist, 'Shear-repair.html')).href : origin + '/#/repair');
    await result.waitFor();
    assert.equal(workers.length, 1, 'The Relate worker should start only on the first recording');
    assert.equal(requests.filter(url => url.endsWith('.wasm')).length, 0);
    const [download] = await Promise.all([page.waitForEvent('download'), button('Download YAML').click()]);
    const candidate = readFileSync(await download.path());
    await record(1);
    assert.equal(workers.length, 2);
    if (!offline) assert.ok(requests.some(url => url.startsWith(origin) && url.endsWith('.wasm')));
    await save.click();
    await panel.getByText('Review #1 already recorded.', { exact: true }).waitFor();
    assert.equal(await rows.count(), 1);
    // Send an inconsistent summary once. The graph worker must re-verify the
    // report even when its input digests duplicate a previously accepted row.
    await page.evaluate(() => {
      const post = Worker.prototype.postMessage;
      Worker.prototype.postMessage = function (message, ...args) {
        if (message.action === 'record') {
          Worker.prototype.postMessage = post;
          message = structuredClone(message);
          message.report.forbiddenRequests++;
        }
        return post.call(this, message, ...args);
      };
    });
    await save.click();
    await panel.getByRole('alert').waitFor();
    assert.equal(await rows.count(), 1, 'A rejected report should preserve the prior session');
    await button('Trace review #1').click();
    await trace.waitFor();
    assert.ok(await trace.locator('li').count() > 0, 'Expected protected operation impacts');
    await page.getByLabel('Example', { exact: true }).selectOption('tie');
    await result.getByRole('button', { name: 'Alternative' }).waitFor();
    await record(2);
    await compare.click();
    await differences.waitFor();
    assert.match(await differences.innerText(), /Same manifest · Contract changed/);
    assert.ok(await differences.locator('li').count() > 0);
    await checkLayout('compare');
    await page.getByLabel('Example', { exact: true }).selectOption('split');
    await page.getByText(/\b1 optimal set\b/).first().waitFor();
    await page.locator('.rr-editor input[type=file]').first().setInputFiles({
      name: 'prior-candidate.yaml', mimeType: 'application/yaml', buffer: candidate,
    });
    await page.waitForFunction(value => document.querySelector('textarea').value === value,
      candidate.toString('utf8').replace(/\r\n?/g, '\n'));
    assert.ok(await save.isDisabled(), 'Edited inputs must invalidate recording');
    await button('Review changes').click();
    await result.getByText('Already satisfied').waitFor();
    await record(3);
    await button('Trace review #3').click();
    await trace.waitFor();
    assert.match(await trace.locator('dd').first().innerText(), /#1\b/);
    await checkLayout('lineage');
    const from = panel.getByLabel('From review');
    const to = panel.getByLabel('To review');
    await from.selectOption({ index: 2 });
    await to.selectOption({ index: 2 });
    assert.ok(await compare.isDisabled());
    await to.selectOption({ index: 0 });
    await compare.click();
    await differences.waitFor();
    assert.match(await differences.innerText(), /Manifest changed · Same contract/);
    await page.getByLabel('Example', { exact: true }).selectOption('conflict');
    await page.locator('[data-testid=review-result][data-status=infeasible]').waitFor();
    await record(4);
    assert.match(await rows.first().innerText(), /Infeasible/);
    await compare.click();
    await differences.waitFor();
    assert.doesNotMatch(await differences.innerText(), /Cost change/);
    const closed = workers[1].waitForEvent('close', { timeout: 10_000 });
    await button('Clear history').click();
    await closed;
    await panel.getByText('History cleared.').waitFor();
    assert.equal(await rows.count(), 0);
    await record(1);
    await page.reload();
    await result.waitFor();
    assert.equal(await rows.count(), 0);
    assert.deepEqual(failures, []);
    if (offline) assert.deepEqual(requests, [], 'Standalone history must not request network assets');
    console.log(`PASS Relate review history · ${offline ? 'file' : 'route'} · ${width}px`);
  } catch (error) {
    console.error(failures, (await panel.textContent({ timeout: 1000 }).catch(() => '')).slice(0, 1300));
    throw error;
  } finally {
    await context.close();
  }
}

const browser = await chromium.launch({ executablePath, headless: true, args: ['--disable-background-networking'] });
try {
  await exercise(browser, true, 390);
  await exercise(browser, false, 1440);
} finally {
  await browser.close();
}
