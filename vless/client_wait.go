package vless

import (
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

var _ N.ReadWaitCreator = (*Conn)(nil)

// CreateReadWaiter lets the copy loop wait without a buffer for the first answer too. The loop
// asks for the waiter before the answer is there; without one it takes a buffer before each
// read, and under Vision, which stays in the read path when the server does not switch to
// direct mode, it asked only once and kept up to 64 KiB through every wait.
func (c *Conn) CreateReadWaiter() (N.ReadWaiter, bool) {
	readWaiter, created := bufio.CreateReadWaiter(c.ExtendedConn)
	if !created || c.responseRead {
		return readWaiter, created
	}
	return &responseReadWaiter{readWaiter, c}, true
}

type responseReadWaiter struct {
	N.ReadWaiter
	conn *Conn
}

func (w *responseReadWaiter) WaitReadBuffer() (buffer *buf.Buffer, err error) {
	if !w.conn.responseRead {
		err = ReadResponse(w.conn.ExtendedConn)
		if err != nil {
			return
		}
		w.conn.responseRead = true
	}
	return w.ReadWaiter.WaitReadBuffer()
}
