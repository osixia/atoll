package settings

import "slices"

// CameraLevel describes permission to receive camera images, not whether an
// application is currently recording: USB assignment cannot tell that.
type CameraLevel string

const (
	CameraNone    CameraLevel = "none"
	CameraUnknown CameraLevel = "unknown"
	CameraOff     CameraLevel = "off"
	CameraReady   CameraLevel = "ready"
	CameraPending CameraLevel = "pending"
)

// CameraStatus is CameraNone without environment: images go to an environment
// only, so the bar has nothing to offer there. Cameras stay in the devices page.
func CameraStatus(devices []Device, environment, scanError string) CameraLevel {
	if environment == "" {
		return CameraNone
	}
	if scanError != "" {
		return CameraUnknown
	}
	level := CameraNone
	waiting := false
	for _, d := range devices {
		if d.Kind != KindCamera || !d.Connected {
			continue
		}
		level = CameraOff
		if environment != "" && d.Attached == environment {
			return CameraReady
		}
		if d.Pending() && slices.Contains(d.Allowed, environment) {
			waiting = true
		}
	}
	if waiting {
		return CameraPending
	}
	return level
}
