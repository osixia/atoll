import { context } from 'esbuild';

// The preview (src/components/preview.tsx): the pages built (npm run
// build) served on this computer alone, to open in a browser. Without
// Wails, the page plays its own answers.
const ctx = await context({});
const {port} = await ctx.serve({servedir: 'dist', host: '127.0.0.1', port: 5174});
console.log(`Aperçu : http://127.0.0.1:${port}/preview.html (Ctrl+C pour arrêter)`);
