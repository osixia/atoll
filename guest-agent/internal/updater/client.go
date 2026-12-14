package updater

import (
	"context"
	"io"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
)

type Conn interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

func Control(ctx context.Context, r *updatev1.Request) error {
	c, err := Dial(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := frame.Write(c, r, guestpackage.MaxHeader+128); err != nil {
		return err
	}
	var reply updatev1.Reply
	if frame.Read(c, &reply, 64, nil) != nil || reply.Status != updatev1.Reply_STATUS_INSTALLED {
		return errRefused
	}
	return nil
}

func Healthy(ctx context.Context, b []byte) error {
	if len(b) != 32 {
		return errRefused
	}
	return Control(ctx, &updatev1.Request{Body: &updatev1.Request_Healthy{Healthy: b}})
}
