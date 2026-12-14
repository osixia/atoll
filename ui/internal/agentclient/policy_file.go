package agentclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/policy"
)

// policyFilePart is the size of each part of a file of the policy, as
// osixia-atoll-agent allows (policystore.FilePart).
const policyFilePart = 128 << 10

// PolicyFile reads from osixia-atoll-agent the file of the policy of print, by
// parts, within policy.MaxFile, and checks its print: what it gives is the
// file the policy designates, or an error.
func (c *Client) PolicyFile(ctx context.Context, print string) ([]byte, error) {
	if !policy.ValidFilePrint(print) {
		return nil, errors.New("fichier de la politique invalide")
	}
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	var data []byte
	for {
		r, err := ipc.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY_FILE, PolicyFile: print, PolicyFileOffset: uint64(len(data))})
		if err != nil {
			return nil, err
		}
		if r.Error != "" {
			return nil, errors.New(r.Error)
		}
		if r.PolicyFileSize > policy.MaxFile || uint64(len(data)+len(r.PolicyFileData)) > r.PolicyFileSize {
			return nil, errors.New("fichier de la politique trop grand")
		}
		if len(r.PolicyFileData) == 0 && uint64(len(data)) < r.PolicyFileSize {
			return nil, errors.New("fichier de la politique interrompu")
		}
		data = append(data, r.PolicyFileData...)
		if uint64(len(data)) == r.PolicyFileSize {
			break
		}
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != print {
		return nil, errors.New("fichier de la politique différent de son empreinte")
	}
	return data, nil
}

// PutPolicyFile gives osixia-atoll-agent a file a policy will refer to, by parts,
// and gives its print, as the policy names it (policy.FileRef).
func (c *Client) PutPolicyFile(ctx context.Context, data []byte) (string, error) {
	if len(data) == 0 || len(data) > policy.MaxFile {
		return "", errors.New("Ce fichier est trop lourd pour la politique.")
	}
	sum := sha256.Sum256(data)
	print := hex.EncodeToString(sum[:])
	for offset := 0; offset < len(data); offset += policyFilePart {
		part := bytes.Clone(data[offset:min(offset+policyFilePart, len(data))])
		if err := c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_PUT_POLICY_FILE, PolicyFile: print, PolicyFileOffset: uint64(offset), PolicyFileSize: uint64(len(data)), PolicyFileData: part}); err != nil {
			return "", err
		}
	}
	return print, nil
}
