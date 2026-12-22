package orgfile

import "crypto/hpke"

// What the computer sends its MDM encrypted, in addition to TLS, for the
// encryption key the organization file gives (Mdm.encryption_key, KEM):
// the administrator code it draws after a use (ARCHITECTURE.md 12.10,
// « Rotation du code sur un poste géré »), bound to the change it belongs
// to, which only the MDM opens.
var (
	mdmKDF  = hpke.HKDFSHA256()
	mdmAEAD = hpke.AES256GCM()
)

// AdministratorCodeID is the size of the identifier of a change of the
// administrator code.
const AdministratorCodeID = 16

func administratorCodeInfo(id []byte) []byte {
	return append([]byte("osixia-atoll administrator code v1\x00"), id...)
}

// SealAdministratorCode encrypts code for the MDM whose encryption key is
// key, bound to the change id.
func SealAdministratorCode(key, id, code []byte) ([]byte, error) {
	public, err := KEM.NewPublicKey(key)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(public, mdmKDF, mdmAEAD, administratorCodeInfo(id), code)
}

// OpenAdministratorCode is the MDM opening, by its private key, the code
// of the change id that SealAdministratorCode encrypted.
func OpenAdministratorCode(private hpke.PrivateKey, id, sealed []byte) ([]byte, error) {
	return hpke.Open(private, mdmKDF, mdmAEAD, administratorCodeInfo(id), sealed)
}
