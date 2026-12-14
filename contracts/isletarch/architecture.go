// Package isletarch defines the supported native and fallback islet models.
// A manifest always names its architecture; empty is only the native default
// of local records written before that field existed.
package isletarch

func Effective(architecture string) string {
	if architecture == "" {
		return "amd64"
	}
	return architecture
}

func Valid(system, architecture string) bool {
	return (system == "linux" || system == "windows") && architecture == "amd64" || system == "linux" && architecture == "arm64"
}

// Runnable is deliberately limited to the supported AMD64 computer. ARM64
// here is the Linux fallback, not support for running Atoll on an ARM host.
func Runnable(host, system, guest string) bool {
	return host == "amd64" && Valid(system, guest)
}

func Emulated(host, guest string) bool { return host != Effective(guest) }
