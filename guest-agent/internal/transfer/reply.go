package transfer

import (
	"errors"
	"fmt"
	"strings"
)

// codes name the failures the command tells apart, in the answer of the guest agent.
var codes = []struct {
	code string
	err  error
}{{"busy", ErrBusy}, {"nothing", ErrNothing}, {"unavailable", ErrUnavailable}}

func errorCode(err error) string {
	for _, c := range codes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return "failed"
}

// replyError decodes "error CODE: TEXT"; an unknown code stays a plain error.
func replyError(line string) error {
	head, text, _ := strings.Cut(strings.TrimPrefix(line, "error "), ": ")
	for _, c := range codes {
		if head == c.code {
			if text == c.err.Error() {
				return c.err
			}
			return fmt.Errorf("%w: %s", c.err, text)
		}
	}
	if text == "" {
		text = line
	}
	return errors.New(text)
}
