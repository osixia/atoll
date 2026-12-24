package desktop

import (
	"context"
	"errors"
	"time"

	"github.com/osixia/atoll/ui/internal/agentclient"
)

// The certificate of this computer for the enterprise networks that ask for
// one, Wi-Fi or cable (ARCHITECTURE.md 9.5, « Certificat de l’ordinateur »),
// in the administrator mode: osixia-atoll-agent makes the key, which stays in
// the TPM, writes its request on a USB key, and checks the certificate read
// back from one. Not a setting: under a network the MDM imposes too.

// SaveNetworkRequest writes the request of the certificate, public, on the
// USB key device; it gives where, for the person.
func (p *API) SaveNetworkRequest(device string) (string, error) {
	if p.app.Agent == nil {
		return "", errNoAgent
	}
	busID, ok := keyBusID(device)
	if !ok || busID == "" {
		return "", errors.New("Choisissez une clé USB.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.SaveNetworkRequest(ctx, busID)
}

// InstallNetworkCertificate gives this computer the certificate chosen on a
// key, in place of the one installed before.
func (p *API) InstallNetworkCertificate(certificate *agentclient.USBFile) error {
	if p.app.Agent == nil {
		return errNoAgent
	}
	if certificate == nil {
		return errors.New("Choisissez le certificat rendu, sur une clé USB.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), usbFilesWithin)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.InstallNetworkCertificate(ctx, *certificate)
}

// ChangeNetworkKey replaces the key, and forgets the certificate installed
// with the former: these networks wait for a new one.
func (p *API) ChangeNetworkKey() error {
	if p.app.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.ChangeNetworkKey(ctx)
}
