// Package wire is what osixia-atoll-fetch knows of the exchange it carries
// (mdmexchange), apart so that it links none of its cryptography.
package wire

const (
	// Path is where the exchange is posted, under the origin of the MDM.
	Path = "/device/v1/exchange"
	// Media is the type of the message and of its answer.
	Media = "application/octet-stream"
	// Max bounds the message and its answer, closed.
	Max = 2 << 20
	// MaxCertificate bounds the certificate of the computer.
	MaxCertificate = 2 << 10
)
