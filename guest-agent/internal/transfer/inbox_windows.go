package transfer

import "errors"

// DefaultInbox: on Windows, the folder is the one of the person of the open
// session, looked up at each send (SessionInbox).
func DefaultInbox() (string, error) {
	return "", errors.New("looked up at each send, in the open session")
}

// SessionInbox gives the folder and the person of each send: the downloads of
// the open session, written with the rights of its person.
func SessionInbox() func() (string, Identity, error) { return OpenSession }
