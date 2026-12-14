// Package frontend embeds the built interface (run `npm run build` first).
package frontend

import "embed"

//go:embed all:dist
var Assets embed.FS
