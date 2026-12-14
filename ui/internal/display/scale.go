package display

import (
	"log"
	"math"
	"slices"
)

// Aim for comparable physical sizes while leaving enough space for the UI.
// These are bounded hints from a monitor, never authoritative measurements.
func automaticScale(o Output) float64 {
	w, h := o.Mode.Width, o.Mode.Height
	if w <= 0 || h <= 0 || w > 32768 || h > 32768 || o.widthMM < 100 || o.widthMM > 2500 || o.heightMM < 60 || o.heightMM > 1500 {
		return 1
	}
	diagonal := math.Hypot(float64(o.widthMM), float64(o.heightMM)) / 25.4
	xdpi := float64(w) * 25.4 / float64(o.widthMM)
	ydpi := float64(h) * 25.4 / float64(o.heightMM)
	// Reject implausible density or aspect ratios (including bogus EDID data).
	if diagonal < 8 || diagonal > 100 || xdpi < 50 || ydpi < 50 || xdpi > 450 || ydpi > 450 || math.Abs(xdpi/ydpi-1) > 0.15 {
		return 1
	}
	ideal := math.Sqrt(xdpi*ydpi) / 120
	if o.Rotation == 90 || o.Rotation == 270 {
		w, h = h, w
	}
	best := 1.0
	for _, scale := range o.Scales {
		if scale < 1 || scale > 2 || float64(w)/scale < 1024 || float64(h)/scale < 720 {
			continue
		}
		if math.Abs(scale-ideal) < math.Abs(best-ideal) {
			best = scale
		}
	}
	return best
}

type scaleSignature struct {
	Mode       Mode
	Rotation   int
	Compositor float64
}

// syncScales sets the compositor back to scale 1, where kanshi, with one of
// its profiles, or a program outside Osixia Atoll left another: the size of a screen is
// applied by the interface itself, and a compositor scale other than 1
// would resample every window and blur it. It runs at startup and on the
// existing screen refresh; a screen, mode and compositor scale get a single
// attempt, so that a failure cannot start a loop. The size the compositor
// had becomes the choice of the screen, saved with the layout. No extra
// polling process or file read is needed.
func (s *Service) syncScales(outputs []Output) bool {
	if s.timer != nil {
		return false
	}
	if s.scaleSeen == nil {
		s.scaleSeen = map[string]scaleSignature{}
	}
	for key := range s.scaleSeen {
		if !slices.ContainsFunc(outputs, func(o Output) bool { return o.Enabled && criteria(o) == key }) {
			delete(s.scaleSeen, key)
		}
	}
	outputs = sorted(outputs)
	layout := Layout{Mirror: mirrored(outputs)}
	change := false
	for _, o := range outputs {
		signature := scaleSignature{o.Mode, o.Rotation, o.compositor}
		if o.Enabled && o.compositor > 0 && math.Abs(o.compositor-1) > 0.001 && s.scaleSeen[criteria(o)] != signature {
			s.scaleSeen[criteria(o)] = signature
			change = true
		}
		layout.Outputs = append(layout.Outputs, Setting{Name: o.Name, Enabled: o.Enabled, Mode: o.Mode, Rotation: o.Rotation, Scale: o.Scale, AutoScale: o.AutoScale, Y: o.Y})
	}
	if !change {
		return false
	}
	s.scaleError = ""
	// The screens keep their places relative to each other: in pixels of
	// the screens, those on the right move to make room.
	if !layout.Mirror {
		for i := range layout.Outputs {
			layout.Outputs[i].Y = int(math.Round(float64(outputs[i].Y) * outputs[i].compositor))
		}
	}
	placed, err := arrange(outputs, layout, s.screens.logical())
	if err == nil {
		err = s.screens.apply(placed)
	}
	if err == nil {
		err = s.screens.keep(placed)
	}
	if err != nil {
		log.Printf("display: compositor scale not set back to 1: %v", err)
		s.scaleError = "La taille de l’affichage n’a pas pu être appliquée. Choisissez une taille dans les réglages de l’écran."
	}
	return true
}
