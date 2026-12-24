package policy

import (
	"maps"
)

// Normalized gives every setting the policy gives its own imposed mark, the
// policy imposing them all at once (Imposed) or not: two policies then
// combine setting by setting.
func (p Policy) Normalized() Policy {
	all := p.Imposed
	n := p
	n.Imposed = false
	n.HomeGroupOrder = fold(p.HomeGroupOrder, all)
	n.HomeEnvironmentOrder = fold(p.HomeEnvironmentOrder, all)
	n.AutomaticBackups = fold(p.AutomaticBackups, all)
	n.AutomaticBackupsKept = fold(p.AutomaticBackupsKept, all)
	n.BackupHours, n.PortalMinutes, n.PrepareUpdateKey = fold(p.BackupHours, all), fold(p.PortalMinutes, all), fold(p.PrepareUpdateKey, all)
	n.FileSending = fold(p.FileSending, all)
	n.ClipboardSending = fold(p.ClipboardSending, all)
	n.USBKindsOff, n.BluetoothKindsOff = fold(p.USBKindsOff, all), fold(p.BluetoothKindsOff, all)
	n.AllowedDevices, n.DeniedDevices = fold(p.AllowedDevices, all), fold(p.DeniedDevices, all)
	n.Lend = fold(p.Lend, all)
	n.Microphone = fold(p.Microphone, all)
	n.Speakers = fold(p.Speakers, all)
	n.USB, n.Camera = fold(p.USB, all), fold(p.Camera, all)
	n.VPN = fold(p.VPN, all)
	n.NetworkKinds = fold(p.NetworkKinds, all)
	n.PortalPages = fold(p.PortalPages, all)
	n.WiFiNetworks, n.CableAccount = p.OrgWiFisNow(), fold(p.CableAccount, all)
	n.WiFi, n.Cable, n.Bluetooth = fold(p.WiFi, all), fold(p.Cable, all), fold(p.Bluetooth, all)
	n.IsletCopies = fold(p.IsletCopies, all)
	n.IsletResets, n.IsletRemovals = fold(p.IsletResets, all), fold(p.IsletRemovals, all)
	n.IsletGraphics3D = fold(p.IsletGraphics3D, all)
	n.IsletSecureBoot = fold(p.IsletSecureBoot, all)
	n.IsletChanges = fold(p.IsletChanges, all)
	n.BatteryPercentage, n.WavesHidden, n.WavesStill, n.HomeCards = fold(p.BatteryPercentage, all), fold(p.WavesHidden, all), fold(p.WavesStill, all), fold(p.HomeCards, all)
	n.KeyboardLayout, n.KeyboardRepeat = fold(p.KeyboardLayout, all), fold(p.KeyboardRepeat, all)
	n.PointerLeftHanded, n.PointerSpeed, n.NaturalScroll, n.PointerAcceleration = fold(p.PointerLeftHanded, all), fold(p.PointerSpeed, all), fold(p.NaturalScroll, all), fold(p.PointerAcceleration, all)
	n.TouchpadTapToClick = fold(p.TouchpadTapToClick, all)
	n.TouchpadDisableWhileTyping = fold(p.TouchpadDisableWhileTyping, all)
	n.TouchpadDisableWithMouse = fold(p.TouchpadDisableWithMouse, all)
	n.OptimizeOnBattery = fold(p.OptimizeOnBattery, all)
	n.PowerProfile, n.VoiceEnhancement = fold(p.PowerProfile, all), fold(p.VoiceEnhancement, all)
	n.ReducedUSBAudio = fold(p.ReducedUSBAudio, all)
	n.AskDevices = fold(p.AskDevices, all)
	n.ScreenOff = fold(p.ScreenOff, all)
	n.PublicPlace = fold(p.PublicPlace, all)
	n.LidLock, n.LidLockPublic = fold(p.LidLock, all), fold(p.LidLockPublic, all)
	n.IdleLock, n.IdleLockPublic = fold(p.IdleLock, all), fold(p.IdleLockPublic, all)
	n.LockOff, n.LockOffPublic = fold(p.LockOff, all), fold(p.LockOffPublic, all)
	n.StayAwake, n.StayAwakePublic = fold(p.StayAwake, all), fold(p.StayAwakePublic, all)
	n.ScreenReader, n.ScreenReaderSpeed = fold(p.ScreenReader, all), fold(p.ScreenReaderSpeed, all)
	n.HighContrast, n.StartupSound = fold(p.HighContrast, all), fold(p.StartupSound, all)
	n.Welcome = fold(p.Welcome, all)
	n.PINMin, n.CodeMin, n.SecurityKey = fold(p.PINMin, all), fold(p.CodeMin, all), fold(p.SecurityKey, all)
	n.Archipelagos = maps.Clone(p.Archipelagos)
	n.DefaultIslet = fold(p.DefaultIslet, all)
	if p.Islets != nil {
		n.Islets = make(map[string]Islet, len(p.Islets))
		for key, r := range p.Islets {
			n.Islets[key] = r.normalized(all)
		}
	}
	return n
}

func fold[T any](s *Setting[T], all bool) *Setting[T] {
	if s == nil {
		return nil
	}
	return &Setting[T]{Value: s.Value, Imposed: s.Imposed || all}
}
