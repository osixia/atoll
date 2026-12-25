package clock

import (
	"context"
	"time"
)

// follow follows nothing: under Windows only an administrator sets the time.
func follow(context.Context) (<-chan struct{}, error) { return nil, nil }

var started = time.Now()

func uptime() time.Duration { return time.Since(started) }
