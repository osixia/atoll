package desktop

// Osixia Atoll is always dark, as the screens of the start: the night mode
// only warms the colours of the screens (display).

// SetHighContrast saves the high contrast and shows it in every window.
func (a *App) SetHighContrast(on bool) error {
	if a.accessibilityImposed().HighContrast {
		return errImposed
	}
	return a.setHighContrast(on)
}

func (a *App) setHighContrast(on bool) error {
	err := a.Preferences.SetHighContrast(on)
	a.appearanceChanged()
	return err
}

// appearanceChanged shows a change of the look in every window: the full
// interface and its views read it again, the bars and veils receive it.
func (a *App) appearanceChanged() {
	a.emit("display:changed", nil)
	a.publishAll()
}
