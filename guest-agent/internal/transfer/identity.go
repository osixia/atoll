package transfer

// Identity is the person a send reads or writes for. On Windows the guest agent runs
// as SYSTEM, the only account the vioserial driver opens its ports to: the
// files the person chose are walked and opened, and the files received
// written, with the rights of the person, never with those of the guest agent, so
// that a session cannot make it read or write what it may not itself. Nil is
// this process, as on Linux where the guest agent runs in the session.
type Identity interface {
	// Do runs fn with the rights of the person.
	Do(fn func() error) error
	Close()
}

func as(id Identity, fn func() error) error {
	if id == nil {
		return fn()
	}
	return id.Do(fn)
}

func release(id Identity) {
	if id != nil {
		id.Close()
	}
}
