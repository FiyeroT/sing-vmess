package vless

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"io"
	"math/big"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

var tlsRegistry []func(conn net.Conn) (loaded bool, netConn net.Conn, reflectType reflect.Type, reflectPointer uintptr)

func init() {
	tlsRegistry = append(tlsRegistry, func(conn net.Conn) (loaded bool, netConn net.Conn, reflectType reflect.Type, reflectPointer uintptr) {
		tlsConn, loaded := N.CastReader[*tls.Conn](conn)
		if !loaded {
			return
		}
		return true, tlsConn.NetConn(), reflect.TypeOf(tlsConn).Elem(), uintptr(unsafe.Pointer(tlsConn))
	})
}

const xrayChunkSize = 8192

type VisionConn struct {
	net.Conn
	reader      *bufio.ChunkReader
	writeAccess sync.Mutex
	input       *bytes.Reader
	rawInput    *bytes.Buffer
	netConn     net.Conn
	logger      logger.Logger

	userUUID               [16]byte
	isTLS                  bool
	numberOfPacketToFilter int
	isTLS12orAbove         bool
	remainingServerHello   int32
	cipher                 uint16
	enableXTLS             bool
	isPadding              bool
	directWrite            atomic.Bool
	writeUUID              bool
	writeRecords           recordTracker
	withinPaddingBuffers   bool
	remainingContent       int
	remainingPadding       int
	currentCommand         byte
	paddingHeader          [5]byte
	paddingHeaderLen       int
	directRead             bool
	remainingBuffers       []*buf.Buffer
	readHolder             ReadHolder
}

func NewVisionConn(conn net.Conn, tlsConn net.Conn, userUUID [16]byte, logger logger.Logger) (*VisionConn, error) {
	var (
		loaded         bool
		reflectType    reflect.Type
		reflectPointer uintptr
		netConn        net.Conn
	)
	for _, tlsCreator := range tlsRegistry {
		loaded, netConn, reflectType, reflectPointer = tlsCreator(tlsConn)
		if loaded {
			break
		}
	}
	if !loaded {
		return nil, E.New("vision: not a valid supported TLS connection: ", reflect.TypeOf(tlsConn))
	}
	inputField, _ := reflectType.FieldByName("input")
	rawInput, _ := reflectType.FieldByName("rawInput")
	input := (*bytes.Reader)(unsafe.Pointer(reflectPointer + inputField.Offset))
	return &VisionConn{
		Conn:     conn,
		reader:   bufio.NewChunkReader(&recordReader{conn, input}, xrayChunkSize),
		input:    input,
		rawInput: (*bytes.Buffer)(unsafe.Pointer(reflectPointer + rawInput.Offset)),
		netConn:  netConn,
		logger:   logger,

		userUUID:               userUUID,
		numberOfPacketToFilter: 8,
		remainingServerHello:   -1,
		isPadding:              true,
		writeUUID:              true,
		withinPaddingBuffers:   true,
		remainingContent:       -1,
		remainingPadding:       -1,
		readHolder:             holdReadWaiter(tlsConn),
	}, nil
}

func (c *VisionConn) Read(p []byte) (n int, err error) {
	for {
		n = c.readRemaining(p)
		if n > 0 {
			return
		}
		if c.directRead {
			return c.netConn.Read(p)
		}
		if len(p) > xrayChunkSize {
			n, err = (&recordReader{c.Conn, c.input}).Read(p)
			if err != nil || !c.readsPadding() {
				return
			}
			err = c.readPadding(p[:n])
		} else {
			var chunkBuffer *buf.Buffer
			chunkBuffer, err = c.reader.ReadChunk()
			if err != nil {
				return 0, err
			}
			if c.readsPadding() {
				err = c.readPadding(chunkBuffer.Bytes())
			} else {
				c.remainingBuffers = append(c.remainingBuffers, buf.As(chunkBuffer.Bytes()))
			}
			chunkBuffer.Reset() // not released: the reader uses it again once c.remainingBuffers is empty
		}
		if err != nil {
			return 0, err
		}
	}
}

// readRemaining reads what is left of the records already taken from the connection.
func (c *VisionConn) readRemaining(p []byte) (n int) {
	for len(c.remainingBuffers) > 0 {
		newN, _ := c.remainingBuffers[0].Read(p[n:])
		if c.remainingBuffers[0].IsEmpty() {
			c.remainingBuffers[0].Release()
			c.remainingBuffers[0] = nil // the array behind the slice lives as long as the connection
			c.remainingBuffers = c.remainingBuffers[1:]
		}
		n += newN
		if n == len(p) {
			break
		}
	}
	return
}

func (c *VisionConn) readsPadding() bool {
	return c.withinPaddingBuffers || c.numberOfPacketToFilter > 0
}

// readPadding takes the padding off data, what one read of the connection gave, and leaves the
// content in c.remainingBuffers.
func (c *VisionConn) readPadding(data []byte) error {
	buffers := c.unPadding(data)
	if c.remainingContent == 0 && c.remainingPadding == 0 {
		switch c.currentCommand {
		case commandPaddingContinue:
			c.withinPaddingBuffers = true
		case commandPaddingEnd:
			c.withinPaddingBuffers = false
			c.remainingContent = -1
			c.remainingPadding = -1
		case commandPaddingDirect:
			c.withinPaddingBuffers = false
			c.directRead = true

			inputBuffer, err := io.ReadAll(c.input)
			if err != nil {
				return err
			}
			buffers = append(buffers, buf.As(inputBuffer))

			rawInputBuffer, err := io.ReadAll(c.rawInput)
			if err != nil {
				return err
			}
			buffers = append(buffers, buf.As(rawInputBuffer))

			// Nothing reads the TLS connection again, its buffers are free.
			*c.input = bytes.Reader{}
			*c.rawInput = bytes.Buffer{}
			c.reader = nil

			c.logger.Trace("XtlsRead readV")
		default:
			return E.New("unknown command ", c.currentCommand)
		}
	} else {
		c.withinPaddingBuffers = c.remainingContent > 0 || c.remainingPadding > 0
	}
	if c.numberOfPacketToFilter > 0 {
		c.filterTLS(buf.ToSliceMulti(buffers))
	}
	c.remainingBuffers = buffers
	return nil
}

func (c *VisionConn) Write(p []byte) (n int, err error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.numberOfPacketToFilter > 0 {
		c.filterTLS([][]byte{p})
	}
	if c.isPadding {
		err = c.writePadding(p)
		if err == nil {
			n = len(p)
		}
		return
	}
	if c.directWrite.Load() {
		return c.netConn.Write(p)
	} else {
		return c.Conn.Write(p)
	}
}

func (c *VisionConn) writePadding(p []byte) error {
	recordsEnd := c.writeRecords.next(p)
	if c.isTLS && c.enableXTLS && !c.writeRecords.lost {
		if recordsEnd == 0 {
			return c.writeBlocks(reshapeBuffer(p), commandPaddingContinue, nil)
		}
		return c.writeBlocks(reshapeBuffer(p[:recordsEnd]), commandPaddingDirect, p[recordsEnd:])
	}
	var (
		command byte
		end     int // of the padded blocks
	)
	blocks := reshapeBuffer(p)
	for i, block := range blocks {
		end += block.Len()
		if c.isTLS && block.Len() > 6 && bytes.Equal(tlsApplicationDataStart, block.To(3)) {
			command = commandPaddingEnd
			if c.enableXTLS {
				command = commandPaddingDirect
			}
		} else if !c.isTLS12orAbove && c.numberOfPacketToFilter <= 1 {
			command = commandPaddingEnd
		}
		if command != commandPaddingContinue {
			blocks = blocks[:i+1]
			break
		}
	}
	return c.writeBlocks(blocks, command, p[end:])
}

// writeBlocks writes the blocks padded, the last one with command, and then rest as command says.
// Each block is a write of its own, so that it begins an outer record: Xray takes the command of
// a block for carried out when the block's header is cut behind the first byte, which happened
// when an outer record that held two blocks ended there.
func (c *VisionConn) writeBlocks(blocks []*buf.Buffer, command byte, rest []byte) error {
	conn := c.Conn
	if command != commandPaddingContinue {
		c.isPadding = false
	}
	if command == commandPaddingDirect {
		c.directWrite.Store(true)
		conn = c.netConn
	}
	for i, block := range blocks {
		blockCommand := commandPaddingContinue
		if i == len(blocks)-1 {
			blockCommand = command
		}
		padded := c.padding(block, blockCommand)
		_, err := c.Conn.Write(padded.Bytes())
		padded.Release()
		if err != nil {
			return err
		}
	}
	if len(rest) == 0 {
		return nil
	}
	if command == commandPaddingDirect {
		c.logger.Trace("XtlsWrite writeV ", len(rest))
		time.Sleep(5 * time.Millisecond) // wtf
	}
	_, err := conn.Write(rest)
	return err
}

func (c *VisionConn) filterTLS(buffers [][]byte) {
	for _, buffer := range buffers {
		c.numberOfPacketToFilter--
		if len(buffer) > 6 {
			if buffer[0] == 22 && buffer[1] == 3 && buffer[2] == 3 {
				c.isTLS = true
				if buffer[5] == 2 {
					c.isTLS12orAbove = true
					c.remainingServerHello = (int32(buffer[3])<<8 | int32(buffer[4])) + 5
					if len(buffer) >= 79 && c.remainingServerHello >= 79 {
						sessionIdLen := int(buffer[43])
						if len(buffer) >= 43+sessionIdLen+3 {
							cipherSuite := buffer[43+sessionIdLen+1 : 43+sessionIdLen+3]
							c.cipher = uint16(cipherSuite[0])<<8 | uint16(cipherSuite[1])
						}
					} else {
						c.logger.Trace("XtlsFilterTls short server hello, tls 1.2 or older? ", len(buffer), " ", c.remainingServerHello)
					}
				}
			} else if bytes.Equal(tlsClientHandShakeStart, buffer[:2]) && buffer[5] == 1 {
				c.isTLS = true
				c.logger.Trace("XtlsFilterTls found tls client hello! ", len(buffer))
			}
		}
		if c.remainingServerHello > 0 {
			end := int(c.remainingServerHello)
			if end > len(buffer) {
				end = len(buffer)
			}
			c.remainingServerHello -= int32(end)
			if bytes.Contains(buffer[:end], tls13SupportedVersions) {
				cipher, ok := tls13CipherSuiteDic[c.cipher]
				if ok && cipher != "TLS_AES_128_CCM_8_SHA256" {
					c.enableXTLS = true
				}
				c.logger.Trace("XtlsFilterTls found tls 1.3! ", len(buffer), " ", c.cipher, " ", c.enableXTLS)
				c.numberOfPacketToFilter = 0
				return
			} else if c.remainingServerHello == 0 {
				c.logger.Trace("XtlsFilterTls found tls 1.2! ", len(buffer))
				c.numberOfPacketToFilter = 0
				return
			}
		}
		if c.numberOfPacketToFilter == 0 {
			c.logger.Trace("XtlsFilterTls stop filtering ", len(buffer))
		}
	}
}

func (c *VisionConn) padding(buffer *buf.Buffer, command byte) *buf.Buffer {
	contentLen := 0
	paddingLen := 0
	if buffer != nil {
		contentLen = buffer.Len()
	}
	if contentLen < 900 && c.isTLS {
		l, _ := rand.Int(rand.Reader, big.NewInt(500))
		paddingLen = int(l.Int64()) + 900 - contentLen
	} else {
		l, _ := rand.Int(rand.Reader, big.NewInt(256))
		paddingLen = int(l.Int64())
	}
	var bufferLen int
	if c.writeUUID {
		bufferLen += 16
	}
	bufferLen += 5
	if buffer != nil {
		bufferLen += buffer.Len()
	}
	bufferLen += paddingLen
	newBuffer := buf.NewSize(bufferLen)
	if c.writeUUID {
		common.Must1(newBuffer.Write(c.userUUID[:]))
		c.writeUUID = false
	}
	common.Must1(newBuffer.Write([]byte{command, byte(contentLen >> 8), byte(contentLen), byte(paddingLen >> 8), byte(paddingLen)}))
	if buffer != nil {
		common.Must1(newBuffer.Write(buffer.Bytes()))
		buffer.Release()
	}
	common.Must(newBuffer.WriteZeroN(paddingLen))
	c.logger.Trace("XtlsPadding ", contentLen, " ", paddingLen, " ", command)
	return newBuffer
}

func (c *VisionConn) unPadding(buffer []byte) []*buf.Buffer {
	var bufferIndex int
	if c.remainingContent == -1 && c.remainingPadding == -1 {
		if len(buffer) >= 21 && bytes.Equal(c.userUUID[:], buffer[:16]) {
			bufferIndex = 16
			c.remainingContent = 0
			c.remainingPadding = 0
			c.currentCommand = 0
		}
	}
	if c.remainingContent == -1 && c.remainingPadding == -1 {
		return []*buf.Buffer{buf.As(buffer).ToOwned()}
	}
	var buffers []*buf.Buffer
	for bufferIndex < len(buffer) {
		if c.remainingContent <= 0 && c.remainingPadding <= 0 {
			if c.currentCommand == 1 {
				buffers = append(buffers, buf.As(buffer[bufferIndex:]).ToOwned())
				break
			} else {
				headerLen := copy(c.paddingHeader[c.paddingHeaderLen:], buffer[bufferIndex:])
				c.paddingHeaderLen += headerLen
				bufferIndex += headerLen
				if c.paddingHeaderLen < len(c.paddingHeader) {
					break
				}
				c.paddingHeaderLen = 0
				c.currentCommand = c.paddingHeader[0]
				c.remainingContent = int(c.paddingHeader[1])<<8 | int(c.paddingHeader[2])
				c.remainingPadding = int(c.paddingHeader[3])<<8 | int(c.paddingHeader[4])
				c.logger.Trace("Xtls Unpadding new block ", bufferIndex, " ", c.remainingContent, " padding ", c.remainingPadding, " ", c.currentCommand)
			}
		} else if c.remainingContent > 0 {
			end := c.remainingContent
			if end > len(buffer)-bufferIndex {
				end = len(buffer) - bufferIndex
			}
			buffers = append(buffers, buf.As(buffer[bufferIndex:bufferIndex+end]).ToOwned())
			c.remainingContent -= end
			bufferIndex += end
		} else {
			end := c.remainingPadding
			if end > len(buffer)-bufferIndex {
				end = len(buffer) - bufferIndex
			}
			c.remainingPadding -= end
			bufferIndex += end
		}
		if bufferIndex == len(buffer) {
			break
		}
	}
	return buffers
}

func (c *VisionConn) Close() error {
	if c.directWrite.Load() {
		return c.netConn.Close()
	}
	return c.Conn.Close()
}

func (c *VisionConn) NeedAdditionalReadDeadline() bool {
	return true
}

// In direct mode the server sends the inner TLS records as they are and Read only passes
// them on from the underlying connection, once the data buffered at the switch is out. The
// connection then reports its read handshake complete and lets the copy loop read the
// underlying connection itself: with its read waiter or splice instead of a buffer held
// through every wait and a copy through user space. The read side alone: writes keep
// going through Write. Only the reading goroutine changes this state, and the copy loop
// asks from that goroutine.

func (c *VisionConn) NeedHandshakeForRead() bool {
	return !c.directRead || len(c.remainingBuffers) > 0
}

func (c *VisionConn) ReaderReplaceable() bool {
	return c.directRead && len(c.remainingBuffers) == 0
}

func (c *VisionConn) UpstreamReader() any {
	return c.netConn
}

func (c *VisionConn) Upstream() any {
	return c.Conn
}

// recordReader reads a TLS record without the look at the byte behind it. crypto/tls takes the
// value 0x15 there for an alert and reads that as a record too. Behind the last padded record
// the byte belongs to the inner connection, and when the server has cut an inner record in two
// it can have any value: one such connection of 256 broke. The look comes when a Read empties
// the record, so the first byte is read alone and the rest taken from the buffer of the TLS
// connection.
type recordReader struct {
	conn  net.Conn
	input *bytes.Reader
}

func (r *recordReader) Read(p []byte) (n int, err error) {
	if len(p) < 2 {
		return r.conn.Read(p)
	}
	n, err = r.conn.Read(p[:1])
	if err != nil {
		return
	}
	m, _ := r.input.Read(p[1:])
	return n + m, nil
}
