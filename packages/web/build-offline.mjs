// Emit a self-contained file with the same React screen and solver as #/repair.
// A separate entry avoids bundling the graph workbench, external fonts or a server.
import { build } from 'vite';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { gzipSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const root = fileURLToPath(new URL('.', import.meta.url));
const wasmPath = '@relate/relate-wasm/relate_bg.wasm';
// Keep the binary out of the JavaScript parser and off the initial render path.
// The dedicated history worker expands it only on the first recording.
const embedded = gzipSync(await readFile(new URL(import.meta.resolve(wasmPath)))).toString('base64');
const result = await build({
  root,
  configFile: false,
  plugins: [{
    name: 'offline-relate-module',
    enforce: 'pre',
    resolveId(id) { if (id === wasmPath + '?url') return '\0offline-relate-module'; },
    load(id) { if (id === '\0offline-relate-module') return 'export default "#relate-module"'; },
  }],
  define: { 'process.env.NODE_ENV': JSON.stringify('production') },
  // A file:// document has an opaque origin. Use a self-contained classic
  // Blob worker so Chrome does not need to fetch a module graph from it.
  worker: { format: 'iife' },
  build: {
    target: 'es2022', write: false, copyPublicDir: false, minify: 'esbuild',
    lib: { entry: join(root, 'src/repair/offline.tsx'), name: 'ShearRepair', formats: ['iife'] },
    rollupOptions: { output: { inlineDynamicImports: true } },
  },
});
const files = (Array.isArray(result) ? result : [result]).flatMap(r => r.output);
const js = files.filter(f => f.type === 'chunk');
const css = files.filter(f => f.type === 'asset' && f.fileName.endsWith('.css'));
if (files.length !== 2 || js.length !== 1 || css.length !== 1)
  throw new Error('Unexpected offline dependencies: ' + files.map(f => f.fileName).join(', '));
const program = js[0].code.replace(/<\/script/gi, '<\\/script');
const styles = String(css[0].source).replace(/<\/style/gi, '<\\/style');
const html = `<!doctype html>
<html lang="en" data-theme="dark"><head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; worker-src blob: data:; connect-src 'none'; base-uri 'none'; form-action 'none'">
<title>Shear · Review RBAC changes</title>
<style>${styles}</style></head>
<body><div id="root"></div><script>${program}</script>
<script type="application/octet-stream" id="relate-module">${embedded}</script></body></html>\n`;
await mkdir(join(root, 'dist'), { recursive: true });
await writeFile(join(root, 'dist/Shear-repair.html'), html);
console.log('Shear-repair.html', Buffer.byteLength(html), 'bytes, SHA-256', createHash('sha256').update(html).digest('hex'));
