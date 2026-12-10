/** Reads dropped files and whole folders into engine inputs (YAML, JSON, Terraform). */
export type SourceFile = { filename: string; content: string };

const VALID = /\.(ya?ml|json|tf|tfvars)$/i;
const SKIP = new Set(['package.json', 'package-lock.json', 'tsconfig.json', 'pnpm-lock.yaml', 'yarn.lock']);

async function readEntry(entry: FileSystemEntry, prefix: string): Promise<SourceFile[]> {
  if (entry.isFile) {
    if (!VALID.test(entry.name) || SKIP.has(entry.name.toLowerCase())) return [];
    const file = await new Promise<File>((res, rej) => (entry as FileSystemFileEntry).file(res, rej));
    return [{ filename: prefix ? `${prefix}/${entry.name}` : entry.name, content: await file.text() }];
  }
  if (entry.isDirectory) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules') return [];
    const reader = (entry as FileSystemDirectoryEntry).createReader();
    const children = await new Promise<FileSystemEntry[]>((res, rej) => {
      const all: FileSystemEntry[] = [];
      const pump = () =>
        reader.readEntries((batch) => {
          if (batch.length === 0) res(all);
          else {
            all.push(...batch);
            pump();
          }
        }, rej);
      pump();
    });
    const next = prefix ? `${prefix}/${entry.name}` : entry.name;
    const out: SourceFile[] = [];
    for (const c of children) out.push(...(await readEntry(c, next)));
    return out;
  }
  return [];
}

export async function readDrop(dt: DataTransfer): Promise<SourceFile[]> {
  const entries = Array.from(dt.items ?? [])
    .map((i) => (typeof i.webkitGetAsEntry === 'function' ? i.webkitGetAsEntry() : null))
    .filter((e): e is FileSystemEntry => Boolean(e));
  if (entries.length) {
    const out: SourceFile[] = [];
    for (const e of entries) out.push(...(await readEntry(e, '')));
    if (out.length) return out;
  }
  return readList(dt.files);
}

export async function readList(list: FileList | null): Promise<SourceFile[]> {
  const out: SourceFile[] = [];
  for (const f of Array.from(list ?? [])) {
    if (VALID.test(f.name) && !SKIP.has(f.name.toLowerCase())) out.push({ filename: f.name, content: await f.text() });
  }
  return out;
}
