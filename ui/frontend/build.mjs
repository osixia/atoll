import { build } from 'esbuild';
import { mkdir, copyFile, readFile, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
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

const compileTailwind = {
  name: 'tailwind-css',
  setup(builder) {
    builder.onLoad({filter: /[/\\]src[/\\]styles\.css$/}, async ({path}) => {
      const css = await readFile(path, 'utf8');
      const result = await postcss([tailwindcss({base: dirname(path)})]).process(css, {from: path, map: false});
      return {contents: result.css, loader: 'css', resolveDir: dirname(path)};
    });
  },
};

// The files of Inter (src/mount.tsx), copied beside the stylesheet that names them.
const fonts = {'.woff2': 'file'};

await mkdir('dist', { recursive: true });
const options = { bundle: true, minify: true, sourcemap: false,
  outdir: 'dist', entryNames: '[name]', target: ['es2020'], jsx: 'automatic',
  define: { 'process.env.NODE_ENV': '"production"' }, legalComments: 'eof', loader: fonts, assetNames: 'fonts/[name]-[hash]', plugins: [externalSonnerStyles, compileTailwind] };
// Only the main page uses a dynamic import. Keep the other windows standalone.
await build({...options, entryPoints: {app: 'src/main.tsx'}, format: 'esm', splitting: true, chunkNames: 'modules/[name]'});
await build({...options, entryPoints: {bar: 'src/bar-main.tsx', vault: 'src/vault-main.tsx'}});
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
await build({ entryPoints: ['src/builder/main.tsx'], bundle: true, minify: true, sourcemap: false,
  outdir: 'builder/dist', entryNames: 'app', target: ['es2020'], jsx: 'automatic',
  define: { 'process.env.NODE_ENV': '"production"' }, legalComments: 'eof', loader: fonts, assetNames: 'fonts/[name]-[hash]', plugins: [externalSonnerStyles, compileTailwind] });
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
