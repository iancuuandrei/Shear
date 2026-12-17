import fs from 'node:fs';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { ReviewHistory } from '@shear/core';
import { NativeRelateDriver } from './driver.js';
import { readRbacFile } from './rbacRepair.js';

function historyPath(file: string) {
  const target = path.resolve(file);
  if (path.extname(target) !== '.rl') throw new Error('Review history requires a dedicated .rl file');
  return target;
}

function existingStore(target: string) {
  const stat = fs.lstatSync(target, { bigint: true, throwIfNoEntry: false });
  if (stat && (!stat.isFile() || !stat.size || stat.nlink !== 1n)) {
    throw new Error('Expected a non-empty regular review history file without symbolic or hard links');
  }
  return stat;
}

async function openHistory<T>(file: string, readOnly: boolean, action: (history: ReviewHistory) => Promise<T>) {
  const db = new NativeRelateDriver(file, { readOnly });
  try {
    const history = new ReviewHistory(db);
    const result = await action(history);
    if (!readOnly) db.checkpoint();
    return result;
  } finally {
    await db.close();
  }
}

export async function readReviewHistory(file: string, query?: { left: string; right: string } | { trace: string }) {
  const target = historyPath(file);
  if (!existingStore(target)) throw new Error('Review history file does not exist');
  return openHistory(target, true, async history => {
    await history.assertStore();
    if (!query) return history.list();
    if ('trace' in query) return history.trace(query.trace);
    return history.compare(query.left, query.right);
  });
}

export async function recordReview(file: string, sourcePath: string, contractPath: string, reportPath: string) {
  const target = historyPath(file);
  const source = readRbacFile(sourcePath);
  const contract = readRbacFile(contractPath);
  const report: unknown = JSON.parse(readRbacFile(reportPath));
  // Serialize writers across the copy, transaction, checkpoint, and publication.
  // Never open the supplied path for writing, even if it is an unrelated store.
  const lock = target + '.write-lock';
  const stage = path.join(lock, 'history.rl');
  fs.mkdirSync(lock, { mode: 0o700 });
  try {
    const original = existingStore(target);
    if (original) {
      fs.copyFileSync(target, stage, fs.constants.COPYFILE_EXCL);
      await openHistory(stage, true, history => history.assertStore());
    }
    const result = await openHistory(stage, false, async history => {
      if (!original) await history.initialize();
      return history.record(source, contract, report);
    });
    if (!result.inserted) return result;

    // Verify persisted data on a fresh native read before replacing anything.
    await openHistory(stage, true, async history => {
      await history.assertStore();
      const persisted = (await history.list()).find(item => item.id === result.review.id);
      if (!isDeepStrictEqual(persisted, result.review)) throw new Error('Review checkpoint failed verification');
    });
    if (original) {
      const current = existingStore(target);
      if (!current || current.dev !== original.dev || current.ino !== original.ino ||
          current.size !== original.size || current.ctimeNs !== original.ctimeNs || current.mtimeNs !== original.mtimeNs) {
        throw new Error('Review history changed during import');
      }
      fs.renameSync(stage, target);
    } else {
      // Exclusive first publication. A racing creator must never be overwritten.
      fs.linkSync(stage, target);
    }
    return result;
  } finally {
    fs.rmSync(stage, { force: true });
    fs.rmdirSync(lock);
  }
}
