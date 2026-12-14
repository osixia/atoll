// Package frontend embeds the built interface (run `npm run build` first).
package frontend

import "embed"

// Only the application files produced by build.mjs. A local preview can
// leave screenshots and other private files in dist.
//
//go:embed dist/index.html dist/app.js dist/app.css dist/bar.html dist/bar.js dist/bar.css
//go:embed dist/vault.html dist/vault.js dist/vault.css dist/fonts/*.woff2 dist/licenses/*.txt
//go:embed dist/banner.css dist/banner-still.css dist/banner-*.svg
//go:embed dist/modules/chunk.js dist/modules/resource-chart.js
var Assets embed.FS
