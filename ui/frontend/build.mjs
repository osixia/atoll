import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { mkdir, copyFile, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { dirname, relative } from 'node:path';
import postcss from 'postcss';
import tailwindcss from '@tailwindcss/postcss';

// Bundle Sonner's exported stylesheet in app.css instead of injecting a style
// element at runtime. The desktop's style-src 'self' CSP stays unchanged.
const externalSonnerStyles = {
  name: 'external-sonner-styles',
  setup(builder) {
    builder.onLoad({filter: /[/\\]sonner[/\\]dist[/\\]index\.mjs$/}, async ({path}) => {
      const source = await readFile(path, 'utf8');
      const injection = /^__insertCSS\("(?:[^"\\]|\\.)*"\);$/m;
      if (!injection.test(source)) throw new Error('Sonner CSS injection changed; review the CSP integration.');
      return {contents: source.replace(injection, ''), loader: 'js', resolveDir: dirname(path)};
    });
    builder.onLoad({filter: /[/\\]@radix-ui[/\\]react-scroll-area[/\\]dist[/\\]index\.mjs$/}, async ({path}) => {
      const source = await readFile(path, 'utf8');
      const injection = 'jsx(ScrollAreaViewportStyle, { nonce })';
      if (source.split(injection).length !== 2) throw new Error('Radix ScrollArea CSS injection changed; review the CSP integration.');
      // The same fixed viewport rules are compiled into styles.css.
      return {contents: source.replace(injection, 'null'), loader: 'js', resolveDir: dirname(path)};
    });
  },
};

const release = process.env.RELEASE === '1';
const cssImports = new Set();
const compileTailwind = {
  name: 'tailwind-css',
  setup(builder) {
    builder.onLoad({filter: /[/\\]src[/\\]styles\.css$/}, async ({path}) => {
      const css = await readFile(path, 'utf8');
      const result = await postcss([tailwindcss({base: dirname(path)})]).process(css, {from: path, map: false});
      // PostCSS resolves these imports before esbuild sees the stylesheet.
      if (release) {
        for (const {type, file} of result.messages) {
          if (type === 'dependency' && file.endsWith('.css')) cssImports.add(relative('.', file));
        }
      }
      return {contents: result.css, loader: 'css', resolveDir: dirname(path)};
    });
  },
};

// The files of Inter (src/mount.tsx), copied beside the stylesheet that names them.
const fonts = {'.woff2': 'file'};

async function licenseText(root, component) {
  const files = (await readdir(root)).filter(file => /^(licen[cs]e|copying|notice|copyright(?:notice)?)(\..*)?$/i.test(file)).sort();
  // This version declares MIT but omits the text from its npm archive.
  if (!files.length && component === 'react-remove-scroll-bar 2.3.8') {
    const path = '../../bin/react-remove-scroll-bar-2.3.8.txt';
    const text = await readFile(path, 'utf8');
    if (createHash('sha256').update(text).digest('hex') !== 'a79aae0c0f21990d9d963bb3c5a79cdcea9a46f8523ba55c58d7fe776b6ebc84') {
      throw new Error(`Unexpected license for ${component} in ${path}`);
    }
    return text;
  }
  if (!files.some(file => /^(licen[cs]e|copying)/i.test(file))) {
    throw new Error(`Missing npm license for ${component} in ${root}`);
  }
  const texts = await Promise.all(files.map(file => readFile(`${root}/${file}`, 'utf8')));
  if (texts.some(text => !text.trim())) throw new Error(`Empty license or notice for ${component}`);
  return texts.join('\n');
}

// Count only files that survived tree shaking, across all chunks and fonts.
async function writeComponents(directory, ...metafiles) {
  const inventory = `${directory}/npm.txt`;
  const licenses = `${directory}/npm-licenses.txt`;
  if (!release) {
    await rm(inventory, {force: true});
    await rm(licenses, {force: true});
    return;
  }
  const roots = new Set();
  function add(file) {
    if (!file.startsWith('node_modules/')) return;
    // Use the innermost installation, including scoped package names.
    const [root] = file.match(/^(?:.*\/)?node_modules\/(?:@[^/]+\/)?[^/]+/);
    roots.add(root);
  }
  for (const {outputs} of metafiles) {
    for (const {inputs} of Object.values(outputs)) {
      for (const [file, {bytesInOutput}] of Object.entries(inputs)) {
        if (!bytesInOutput) continue;
        if (file === 'src/styles.css') cssImports.forEach(add);
        else add(file);
      }
    }
  }
  const components = new Map();
  for (const root of roots) {
    const {name, version} = JSON.parse(await readFile(`${root}/package.json`, 'utf8'));
    if (!name || !version || /\s/.test(name + version)) throw new Error(`Invalid npm component: ${root}`);
    components.set(`${name} ${version}`, root);
  }
  const names = [...components.keys()].sort();
  const texts = [];
  for (const name of names) {
    texts.push(`${name}\n\n${await licenseText(components.get(name), name)}\n`);
  }
  await writeFile(inventory, names.join('\n') + '\n');
  await writeFile(licenses, texts.join('\n'));
}

await mkdir('dist', { recursive: true });
const options = { bundle: true, minify: true, sourcemap: false, metafile: release,
  outdir: 'dist', entryNames: '[name]', target: ['es2020'], jsx: 'automatic',
  define: { 'process.env.NODE_ENV': '"production"' }, legalComments: 'eof', loader: fonts, assetNames: 'fonts/[name]-[hash]', plugins: [externalSonnerStyles, compileTailwind] };
// Only the main page uses a dynamic import. Keep the other windows standalone.
const app = await build({...options, entryPoints: {app: 'src/main.tsx'}, format: 'esm', splitting: true, chunkNames: 'modules/[name]'});
const windows = await build({...options, entryPoints: {bar: 'src/bar-main.tsx', vault: 'src/vault-main.tsx'}});
await copyFile('index.html', 'dist/index.html');
// Secondary windows keep the same page/CSP but load only their own bundle.
const barPage = (await readFile('index.html', 'utf8')).replace('./app.js', './bar.js').replace('./app.css', './bar.css');
await writeFile('dist/bar.html', barPage);
// The window of the vault of the person, before the interface.
const vault = (await readFile('index.html', 'utf8')).replace('./app.js', './vault.js').replace('./app.css', './vault.css');
await writeFile('dist/vault.html', vault);
// The same page for the preview (make preview), served in a browser.
await writeFile('dist/preview.html', vault);
// The window of the tool that creates islets, of the same look.
await mkdir('builder/dist', {recursive: true});
const builder = await build({...options, entryPoints: ['src/builder/main.tsx'], outdir: 'builder/dist', entryNames: 'app'});
await copyFile('builder/index.html', 'builder/dist/index.html');
await mkdir('builder/dist/licenses', {recursive: true});
await copyFile('licenses/shadcn-ui-MIT.txt', 'builder/dist/licenses/shadcn-ui.txt');
await copyFile('licenses/inter-OFL.txt', 'builder/dist/licenses/inter.txt');
// The banner of the captive portal, drawn by the same code as the waves of
// the bar (src/banner.ts).
const banner = await build({ entryPoints: ['src/banner.ts'], bundle: true, write: false, format: 'esm', platform: 'node' });
const images = await import(`data:text/javascript;base64,${Buffer.from(banner.outputFiles[0].text).toString('base64')}`);
for (const [layer, svg] of images.bannerLayers().entries()) await writeFile(`dist/banner-${layer}.svg`, svg);
await writeFile('dist/banner.css', images.bannerStyle());
await writeFile('dist/banner-still.css', images.bannerStyle(true));
await mkdir('dist/licenses', {recursive: true});
await copyFile('licenses/shadcn-ui-MIT.txt', 'dist/licenses/shadcn-ui.txt');
await copyFile('licenses/inter-OFL.txt', 'dist/licenses/inter.txt');
await writeComponents('dist/licenses', app.metafile, windows.metafile);
await writeComponents('builder/dist/licenses', builder.metafile);
