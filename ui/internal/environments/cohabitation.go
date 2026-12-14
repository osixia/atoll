package environments

// CohabitationRelease preserves the outgoing group's standby/stop choice.
// None only allows cohabitation with another None group; otherwise the
// incoming group's choice releases the outgoing one. Pause remains legacy.
func CohabitationRelease(outgoing, incoming Release) Release {
	if outgoing == ReleaseNone {
		if incoming == ReleaseNone || ValidRelease(incoming) {
			return incoming
		}
	} else if ValidRelease(outgoing) {
		return outgoing
	}
	return ReleaseStandby
}

func (m *Manager) separation(first, second string) Release {
	if m.group(first) == m.group(second) {
		return ReleaseNone
	}
	return CohabitationRelease(m.release(m.group(first)), m.release(m.group(second)))
}

// Cohabit reports whether incoming may start while outgoing stays in memory:
// opening incoming then releases nothing of outgoing (Isolate).
func (m *Manager) Cohabit(outgoing, incoming string) bool {
	return m.separation(outgoing, incoming) == ReleaseNone
}
