package p11relay

// OpenSSLConfig is the configuration of OpenSSL for wpa_supplicant: the
// provider of the keys of the token beside its own, provider and module by
// their paths, and the only signature the key of this computer makes,
// ECDSA over SHA-256, whatever the server prefers. Everything the provider of
// OpenSSL can do stays with it, the proof of the server first: the other one
// serves the keys of the token alone.
func OpenSSLConfig(provider, module string) string {
	return `openssl_conf = init

[init]
providers = providers
alg_section = algorithms
ssl_conf = tls

[algorithms]
default_properties = ?provider=default

[providers]
default = default_provider
pkcs11 = pkcs11_provider

[default_provider]
activate = 1

[pkcs11_provider]
module = ` + provider + `
pkcs11-module-path = ` + module + `
pkcs11-module-login-behavior = never
pkcs11-module-load-behavior = early
activate = 1

[tls]
system_default = tls_default

[tls_default]
ClientSignatureAlgorithms = ECDSA+SHA256
`
}
