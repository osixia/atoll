package speech

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const Dir = "/usr/local/libexec/osixia-atoll/pocket-tts"

type pocketFiles struct{ dir string }

func (f pocketFiles) installed() error {
	for _, name := range []string{"pocket-tts", "french.yaml", "kyutai-fr.safetensors", "kyutai-fr-tokenizer.json", "estelle.safetensors"} {
		if _, err := os.Stat(filepath.Join(f.dir, name)); err != nil {
			return err
		}
	}
	return nil
}

type pocket struct {
	dir   string
	speed int
}

func (f pocketFiles) start(set Settings) (synthesizer, error) {
	if set.Speed < 80 || set.Speed > 200 {
		return nil, errors.New("speech: invalid speed")
	}
	return pocket{f.dir, set.Speed}, nil
}

func (p pocket) say(ctx context.Context, text string) (sound, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp(runtimeDir(), "osixia-atoll-voice-")
	if err != nil {
		return sound{}, err
	}
	defer os.RemoveAll(dir)
	output := filepath.Join(dir, "speech.wav")
	cmd := exec.CommandContext(ctx, filepath.Join(p.dir, "pocket-tts"), "generate", "--quiet", "--quantize",
		"--config", filepath.Join(p.dir, "french.yaml"), "--voice", filepath.Join(p.dir, "estelle.safetensors"),
		"--output-path", output, "--text=-")
	// By the standard input, never the arguments, which other accounts
	// read in /proc: the text spoken is what the screen shows.
	cmd.Stdin = strings.NewReader(numberWords(text))
	cmd.Dir = p.dir
	cmd.Env = []string{"HF_HUB_OFFLINE=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Run(); err != nil {
		return sound{}, fmt.Errorf("pocket-tts: %w", err)
	}
	data, err := readBounded(output, 16<<20)
	if err != nil {
		return sound{}, err
	}
	s, err := decodeWAV(data)
	s = trimPocketLead(s)
	s.rate = s.rate * p.speed / 100
	return s, err
}

func (pocket) stop() {}

// readBounded reads the regular file at path, refused beyond limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("sound file refused")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("sound file refused")
	}
	return data, err
}

func runtimeDir() string {
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return dir
	}
	return fmt.Sprintf("/run/user/%d", os.Geteuid())
}
