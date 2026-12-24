package vless

import (
	"net"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

var _ N.ReadWaitCreator = (*VisionConn)(nil)

// ReadHolder is the read waiter of a TLS connection that can take several records in one call.
// While it is held a call takes one record and does not look at what is behind it. Vision holds
// it while blocks are padded: behind the block with the command "direct" the raw data of the
// server waits in the same buffer, looks like further records, and must not be decrypted.
type ReadHolder interface {
	N.ReadWaiter
	SetReadHold(hold bool)
}

func holdReadWaiter(tlsConn net.Conn) ReadHolder {
	readWaiter, created := bufio.CreateReadWaiter(tlsConn)
	if !created {
		return nil
	}
	readHolder, loaded := readWaiter.(ReadHolder)
	if !loaded {
		return nil
	}
	readHolder.SetReadHold(true)
	return readHolder
}

// CreateReadWaiter lets the copy loop wait for the TLS connection without a buffer while the
// padding lasts, and for good when the server does not switch to direct mode. A connection
// without a hold has no read waiter here: the loop reads it through Read, record by record.
func (c *VisionConn) CreateReadWaiter() (N.ReadWaiter, bool) {
	if c.ReaderReplaceable() {
		return bufio.CreateReadWaiter(c.netConn)
	}
	if c.readHolder == nil {
		return nil, false
	}
	readWaiter, created := bufio.CreateReadWaiter(c.Conn)
	if !created {
		return nil, false
	}
	return &visionReadWaiter{conn: c, readWaiter: readWaiter}, true
}

type visionReadWaiter struct {
	conn       *VisionConn
	released   bool // the hold
	readWaiter N.ReadWaiter
	options    N.ReadWaitOptions
}

func (w *visionReadWaiter) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	w.options = options
	return w.readWaiter.InitializeReadWaiter(options)
}

func (w *visionReadWaiter) WaitReadBuffer() (*buf.Buffer, error) {
	c := w.conn
	for len(c.remainingBuffers) == 0 && !c.directRead {
		if !w.released && !c.readsPadding() {
			// The padding is over and the server stays inside of the TLS connection.
			w.released = true
			c.readHolder.SetReadHold(false)
		}
		buffer, err := w.readWaiter.WaitReadBuffer()
		if err != nil {
			return nil, err
		}
		if !c.readsPadding() {
			return buffer, nil
		}
		err = c.readPadding(buffer.Bytes())
		buffer.Release()
		if err != nil {
			return nil, err
		}
	}
	buffer := w.options.NewBuffer()
	n, err := c.Read(buffer.FreeBytes())
	if err != nil {
		buffer.Release()
		return nil, err
	}
	buffer.Truncate(n)
	w.options.PostReturn(buffer)
	return buffer, nil
}
