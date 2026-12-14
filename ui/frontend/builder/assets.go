// Package builder embeds the window of the tool that creates islets (npm run
// build first). It shares the components and the look of the interface, in the
// same frontend, and only those it uses.
package builder

import "embed"

//go:embed all:dist
var Assets embed.FS
