package sysvm

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	"google.golang.org/protobuf/proto"
)

// WriteTime bounds a control write, including its wait for another writer.
const WriteTime = 2 * time.Second

// ApplyTime bounds an acknowledged control operation, including its write.
const ApplyTime = 8 * time.Second

// Serial is a context-aware mutex. Its zero value is ready to use.
type Serial struct {
	once  sync.Once
	token chan struct{}
}

func (s *Serial) Lock(ctx context.Context) (func(), error) {
	s.once.Do(func() { s.token = make(chan struct{}, 1) })
	select {
	case s.token <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-s.token
			return nil, err
		}
		return func() { <-s.token }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Writer serialises complete frames. An interrupted or failed write closes
// the connection: a partial frame must never be followed by another frame.
type Writer struct{ serial Serial }

func (w *Writer) Write(ctx context.Context, conn net.Conn, message proto.Message, max int) error {
	ctx, cancel := context.WithTimeout(ctx, WriteTime)
	defer cancel()
	unlock, err := w.serial.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	deadline, _ := ctx.Deadline()
	if err := conn.SetWriteDeadline(deadline); err != nil {
		_ = conn.Close()
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	err = frame.Write(conn, message, max)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
	}
	return err
}
