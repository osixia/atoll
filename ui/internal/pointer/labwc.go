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
// libinput section of its configuration file, for the mice ("non-touch"
// devices), then labwc reloads its configuration.
type labwcFile struct{ path string }

// The settings live between these markers, so that the rest of the file,
// written by the product, is never touched.
var markers = labwc.Markers{Begin: "<!-- osixia-atoll:pointer -->", End: "<!-- /osixia-atoll:pointer -->"}

var errLabwc = errors.New("Réglages de la souris indisponibles : configuration de labwc illisible.")

type libinputDevice struct {
	Category      string `xml:"category,attr"`
	LeftHanded    string `xml:"leftHanded"`
	PointerSpeed  string `xml:"pointerSpeed"`
	AccelProfile  string `xml:"accelProfile"`
	NaturalScroll string `xml:"naturalScroll"`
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
		Device libinputDevice `xml:"device"`
	}
	if xml.Unmarshal([]byte(block), &d) != nil {
		return Settings{}, errLabwc
	}
	speed, _ := strconv.ParseFloat(d.Device.PointerSpeed, 64)
	return Settings{
		LeftHanded:    d.Device.LeftHanded == "yes",
		Speed:         speed,
		Acceleration:  d.Device.AccelProfile != "flat",
		NaturalScroll: d.Device.NaturalScroll == "yes",
	}, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// render writes the libinput section for the mice.
func render(s Settings) string {
	profile := "flat"
	if s.Acceleration {
		profile = "adaptive"
	}
	return fmt.Sprintf(`%s
  <libinput>
    <device category="non-touch">
      <leftHanded>%s</leftHanded>
      <pointerSpeed>%.2f</pointerSpeed>
      <accelProfile>%s</accelProfile>
      <naturalScroll>%s</naturalScroll>
    </device>
  </libinput>
  %s`, markers.Begin, yesNo(s.LeftHanded), s.Speed, profile, yesNo(s.NaturalScroll), markers.End)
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
