import fs from 'node:fs';
import path from 'node:path';
import type { SourceInput } from '@kubecut/core';

const VALID_EXTS = new Set(['.yaml', '.yml', '.json', '.tf']);
const IGNORED_DIRS = new Set(['node_modules', 'dist', 'build', 'coverage', 'vendor', '.git']);
const IGNORED_FILES = new Set([
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'tsconfig.base.json',
  'pnpm-lock.yaml',
  'yarn.lock',
]);

export function loadManifestInputs(targets: string[]): SourceInput[] {
  const inputs: SourceInput[] = [];
  const visitedDirs = new Set<string>();
  const seenNames = new Set<string>();

  const visit = (targetPath: string, rootBase: string) => {
    let stat: fs.Stats;
    try {
      stat = fs.statSync(targetPath);
    } catch {
      return; // Skip broken symlinks or inaccessible entries cleanly
    }
    if (stat.isDirectory()) {
      let real: string;
      try {
        real = fs.realpathSync(targetPath);
      } catch {
        return;
      }
      if (visitedDirs.has(real)) return; // symlink loop protection
      visitedDirs.add(real);
      const entries = fs.readdirSync(targetPath).sort();
      for (const entry of entries) {
        if (entry.startsWith('.') || IGNORED_DIRS.has(entry)) continue;
        visit(path.join(targetPath, entry), rootBase);
      }
      return;
    }
    const base = path.basename(targetPath).toLowerCase();
    if (IGNORED_FILES.has(base)) return;
    const ext = path.extname(targetPath).toLowerCase();
    if (!VALID_EXTS.has(ext)) return;
    let rel = path.relative(rootBase, targetPath).replace(/\\/g, '/') || path.basename(targetPath);
    if (seenNames.has(rel)) {
      rel = path.relative(process.cwd(), targetPath).replace(/\\/g, '/') || targetPath.replace(/\\/g, '/');
    }
    seenNames.add(rel);
    inputs.push({
      filename: rel,
      content: fs.readFileSync(targetPath, 'utf-8'),
    });
  };

  for (const t of targets) {
    if (t === '-') continue;
    const abs = path.resolve(t);
    if (!fs.existsSync(abs)) {
      throw new Error(`Path not found: ${t}`);
    }
    const rootBase = fs.statSync(abs).isDirectory() ? abs : path.dirname(abs);
    visit(abs, rootBase);
  }

  return inputs;
}

async function readStdinUtf8(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf-8') : chunk);
  }
  return Buffer.concat(chunks).toString('utf-8');
}

export async function loadManifestInputsWithStdin(targets: string[]): Promise<SourceInput[]> {
  const hasStdin = targets.includes('-');
  const fileTargets = targets.filter((t) => t !== '-');
  const inputs = loadManifestInputs(fileTargets);

  if (hasStdin) {
    const content = await readStdinUtf8();
    const trimmed = content.trim();
    if (trimmed.length > 0) {
      const isJson = trimmed.startsWith('{') || trimmed.startsWith('[');
      inputs.push({
        filename: isJson ? 'stdin.json' : 'stdin.yaml',
        content,
      });
    }
  }

  return inputs;
}
