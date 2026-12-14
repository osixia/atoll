import { build } from 'esbuild';
import { readdir, rm } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { spawnSync } from 'node:child_process';

// The tests of the interface (src/**/*.test.ts, *.test.tsx): compiled by
// esbuild, as the interface, then run by the test runner of Node, in a
// simulated DOM (src/test/dom.ts). No browser and no other test tool.
async function tests(dir) {
  const found = [];
  for (const entry of await readdir(dir, {withFileTypes: true})) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...await tests(path));
    else if (/\.test\.tsx?$/.test(entry.name)) found.push(path);
  }
  return found;
}

const out = '.test-build';
await rm(out, {recursive: true, force: true});
const entries = await tests('src');
if (entries.length === 0) process.exit(0);
await build({entryPoints: entries, outdir: out, outbase: 'src', bundle: true, platform: 'node', format: 'esm',
  target: ['node20'], jsx: 'automatic', sourcemap: 'inline', loader: {'.css': 'empty', '.woff2': 'empty'},
  external: ['happy-dom'], define: {'process.env.NODE_ENV': '"test"'}, logLevel: 'warning'});
const compiled = entries.map(e => join(out, relative('src', e)).replace(/\.tsx?$/, '.js'));
const run = spawnSync(process.execPath, ['--enable-source-maps', '--test', ...compiled], {stdio: 'inherit'});
await rm(out, {recursive: true, force: true});
process.exit(run.status ?? 1);
