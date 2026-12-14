package environments

import "errors"

// DefaultColor is the colour of an islet the policy and the person leave
// alone: a blue-green of the palette, far from the warning, the danger
// and the violet of the actions.
const DefaultColor = "#0891b2"

// SystemIcon is the icon of an islet the policy and the person leave alone,
// by the system of its image: « Carreaux » for Windows, « Fenêtre » else.
func SystemIcon(system string) string {
	if system == "windows" {
		return "grid-2x2"
	}
	return "terminal"
}

// ValidIcon checks the stable keys of the icon choices offered by the interface.
func ValidIcon(icon string) bool {
	switch icon {
	case "terminal", "globe", "grid-2x2", "briefcase", "house", "folder", "book-open", "mail", "camera", "music", "palette", "heart", "leaf", "star", "gamepad-2":
		return true
	}
	return false
}

// SetIcon chooses an icon; empty restores that of the catalog.
func SetIcon(id, icon string) error {
	if _, ok := Find(id); !ok {
		return errors.New(errUnknown)
	}
	if icon != "" && !ValidIcon(icon) {
		return errors.New("Icône inconnue.")
	}
	appearance.Lock()
	defer appearance.Unlock()
	if icon == "" {
		delete(appearance.icons, id)
	} else {
		appearance.icons[id] = icon
	}
	return nil
}
