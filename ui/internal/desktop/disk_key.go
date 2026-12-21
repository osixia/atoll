package desktop

// diskKey is how far the protection of the disk is, on our ISO after the
// installation (ARCHITECTURE.md 6.0.1), as osixia-atoll-agent says it in
// its changes (ACTION_WATCH), never polled; -1 without.
func (a *App) diskKey() int {
	if a.Agent == nil {
		return -1
	}
	return a.Agent.DiskKey()
}

// diskKeyShown is diskKey for the view of the bar, nil without.
func (a *App) diskKeyShown() *int {
	if p := a.diskKey(); p >= 0 {
		return &p
	}
	return nil
}
