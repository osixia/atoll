package devsession

import (
	"encoding/xml"
	"errors"
	"os"
	"strings"

	"github.com/osixia/atoll/ui/internal/labwc"
)

var developmentKeys = labwc.Markers{
	Begin: "<!-- Atoll development keys: begin -->",
	End:   "<!-- Atoll development keys: end -->",
}

var developmentMouse = labwc.Markers{
	Begin: "<!-- Atoll development mouse: begin -->",
	End:   "<!-- Atoll development mouse: end -->",
}

var developmentWindows = labwc.Markers{
	Begin: "<!-- Atoll development windows: begin -->",
	End:   "<!-- Atoll development windows: end -->",
}

// developmentTools are the windows of development that may come above the
// full interface, always on top as it is: the terminal of Super+Return
// (x-terminal-emulator, Terminator here, or GNOME Terminal), the
// browser and the editor, named exactly. Never a pattern that could reach a
// window of Atoll (net.osixia.atoll.*) or of an islet (osixia-atoll-vm-*),
// which would then cover the bars.
var developmentTools = []string{"terminator", "org.gnome.Terminal", "firefox*", "code"}

// Configure updates only the development session's working copy. Preserve the
// screen, bar, keyboard and pointer settings already written by the interface.
func Configure(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var root struct {
		XMLName xml.Name `xml:"labwc_config"`
	}
	if err := xml.Unmarshal(data, &root); err != nil {
		return err
	}
	config, ok := developmentKeys.Set(string(data), developmentKeys.Begin+`
  <keyboard>
    <keybind key="W-F4"><action name="Close" /></keybind>
    <keybind key="W-Down">
      <action name="ForEach">
        <query identifier="osixia-atoll-vm-*" monitor="current" />
        <then>
          <action name="Focus" />
          <action name="ForEach">
            <query monitor="current" />
            <then>
              <action name="If">
                <query identifier="osixia-atoll*" />
                <else><action name="Iconify" /></else>
              </action>
            </then>
          </action>
          <action name="Focus" />
          <action name="Raise" />
        </then>
      </action>
    </keybind>
  </keyboard>
  `+developmentKeys.End, "</labwc_config>")
	if !ok {
		return errors.New("missing development keyboard configuration")
	}
	config, ok = developmentMouse.Set(config, developmentMouse.Begin+`
  <mouse>
    <context name="Close">
      <mousebind button="Left" action="Click"><action name="Close" /></mousebind>
    </context>
    <context name="Maximize">
      <mousebind button="Left" action="Click"><action name="ToggleMaximize" /></mousebind>
    </context>
    <context name="Iconify">
      <mousebind button="Left" action="Click"><action name="Iconify" /></mousebind>
    </context>
    <context name="Border">
      <mousebind button="Left" action="Press"><action name="Focus" /><action name="Raise" /></mousebind>
      <mousebind button="Left" action="Drag"><action name="Resize" /></mousebind>
    </context>
    <context name="Frame">
      <mousebind button="W-Left" action="Press"><action name="Focus" /><action name="Raise" /></mousebind>
      <mousebind button="W-Left" action="Drag"><action name="Move" /></mousebind>
      <mousebind button="W-Right" action="Press"><action name="Focus" /><action name="Raise" /></mousebind>
      <mousebind button="W-Right" action="Drag"><action name="Resize" /></mousebind>
    </context>
  </mouse>
  `+developmentMouse.End, "</labwc_config>")
	if !ok {
		return errors.New("missing development mouse configuration")
	}
	var tools strings.Builder
	for _, id := range developmentTools {
		tools.WriteString(`    <windowRule identifier="` + id + `"><action name="ToggleAlwaysOnTop" /></windowRule>` + "\n")
	}
	config, ok = developmentWindows.Set(config, developmentWindows.Begin+`
  <windowRules>
`+tools.String()+`  </windowRules>
  `+developmentWindows.End, "</labwc_config>")
	if !ok {
		return errors.New("missing development windows configuration")
	}
	// Keep the product's lack of invisible resize areas between bars and
	// guests, including existing development copies prepared with 6 pixels.
	// Tool windows keep their real borders and Super+right-drag resizing.
	config = strings.Replace(config, "<minimumArea>6</minimumArea>", "<minimumArea>0</minimumArea>", 1)
	if config == string(data) {
		return nil
	}
	return labwc.Replace(path, []byte(config))
}
