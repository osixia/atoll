package installmedia

// Locales maps each installation language to its glibc source name.
// Both the system builder and the installer use these UTF-8 locales.
func Locales() map[string]string {
	return map[string]string{"fr": "fr_FR", "en": "en_GB"}
}
