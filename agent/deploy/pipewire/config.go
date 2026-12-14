// Package pipewire embeds the private islet daemon configuration in osixia-atoll-agent.
package pipewire

import _ "embed"

//go:embed islet.conf
var Config string
