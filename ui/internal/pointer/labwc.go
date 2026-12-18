package pointer

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/osixia/atoll/ui/internal/labwc"
)

// labwcFile applies the settings to the target compositor: they go into the
// libinput section of its configuration file, for mice and touchpads,
// then labwc reloads its configuration.
type labwcFile struct{ path string }

// The settings live between these markers, so that the rest of the file,
// written by the product, is never touched.
var markers = labwc.Markers{Begin: "<!-- osixia-atoll:pointer -->", End: "<!-- /osixia-atoll:pointer -->"}

var errLabwc = errors.New("Réglages de la souris indisponibles : configuration de labwc illisible.")

type libinputDevice struct {
	Category           string `xml:"category,attr"`
	LeftHanded         string `xml:"leftHanded"`
	PointerSpeed       string `xml:"pointerSpeed"`
	AccelProfile       string `xml:"accelProfile"`
	NaturalScroll      string `xml:"naturalScroll"`
	Tap                string `xml:"tap"`
	DisableWhileTyping string `xml:"disableWhileTyping"`
	SendEventsMode     string `xml:"sendEventsMode"`
}

func (l *labwcFile) read() (Settings, error) {
	data, err := os.ReadFile(l.path)
	if err != nil {
		return Settings{}, errLabwc
	}
	block, found := markers.Block(string(data))
	if !found {
		return Defaults, nil
	}
	var d struct {
		Devices []libinputDevice `xml:"device"`
	}
	if xml.Unmarshal([]byte(block), &d) != nil {
		return Settings{}, errLabwc
	}
	settings := Defaults
	for _, device := range d.Devices {
		switch device.Category {
		case "non-touch":
			settings.LeftHanded = device.LeftHanded == "yes"
			settings.Speed, err = strconv.ParseFloat(device.PointerSpeed, 64)
			if err != nil || !settings.valid() {
				return Settings{}, errLabwc
			}
			settings.Acceleration = device.AccelProfile != "flat"
			settings.NaturalScroll = device.NaturalScroll == "yes"
		case "touchpad":
			settings.TapToClick = device.Tap == "yes"
			settings.DisableWhileTyping = device.DisableWhileTyping == "yes"
			settings.DisableWithMouse = device.SendEventsMode == "disabledOnExternalMouse"
		}
	}
	return settings, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// render writes the libinput section with the same pointer options for both devices.
func render(s Settings) string {
	profile := "flat"
	if s.Acceleration {
		profile = "adaptive"
	}
	sendEvents := "yes"
	if s.DisableWithMouse {
		sendEvents = "disabledOnExternalMouse"
	}
	common := fmt.Sprintf(`
      <leftHanded>%s</leftHanded>
      <pointerSpeed>%.2f</pointerSpeed>
      <accelProfile>%s</accelProfile>
      <naturalScroll>%s</naturalScroll>`, yesNo(s.LeftHanded), s.Speed, profile, yesNo(s.NaturalScroll))
	return fmt.Sprintf(`%s
  <libinput>
    <device category="non-touch">%s
    </device>
    <device category="touchpad">%s
      <tap>%s</tap>
      <disableWhileTyping>%s</disableWhileTyping>
      <sendEventsMode>%s</sendEventsMode>
    </device>
  </libinput>
  %s`, markers.Begin, common, common, yesNo(s.TapToClick), yesNo(s.DisableWhileTyping), sendEvents, markers.End)
}

func (l *labwcFile) write(s Settings) error {
	data, err := os.ReadFile(l.path)
	if err != nil {
		return errLabwc
	}
	config, ok := markers.Set(string(data), render(s), "</labwc_config>")
	if !ok {
		return errLabwc
	}
	if err := labwc.Replace(l.path, []byte(config)); err != nil {
		return errors.New("La configuration de labwc n’a pas pu être enregistrée.")
	}
	return labwc.Reload()
}
