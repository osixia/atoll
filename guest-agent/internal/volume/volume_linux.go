package volume

import (
	"context"
	"os/exec"
)

// wpctl drives PipeWire through WirePlumber, the audio of the supported
// Linux desktops.
const wpctl = "wpctl"

func pin(ctx context.Context) error {
	for _, device := range []string{"@DEFAULT_AUDIO_SINK@", "@DEFAULT_AUDIO_SOURCE@"} {
		for _, args := range [][]string{{"set-volume", device, "1.0"}, {"set-mute", device, "0"}} {
			if err := exec.CommandContext(ctx, wpctl, args...).Run(); err != nil {
				return err
			}
		}
	}
	return nil
}
