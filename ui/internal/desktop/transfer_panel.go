package desktop

// keepTransferPanel says whether a compact view stays when it loses the
// focus: that of the copied text while it is sent or failed, whose result
// nothing else shows. The view of a send of files always goes on a click
// elsewhere: its icon in the bar shows it again, and nothing is lost, only
// its buttons abandon, stop or forget a send (ARCHITECTURE.md 11.7).
func (a *App) keepTransferPanel() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.device == DeviceClipboard && (a.clipboardTransfer != nil || a.clipboardFailed)
}
