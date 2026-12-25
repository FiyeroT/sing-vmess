package vless

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	mathRand "math/rand"
	"net"
	"sort"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const testUser = "8b6f0f5e-2c43-4a61-9d0e-1f6f2a7c9b11"

func testCertificate(t testing.TB) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// testPair is a TCP connection over the loopback: what one side writes waits in the socket of
// the other, as on a real path.
func testPair(t testing.TB) (net.Conn, net.Conn) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

// paddedBlock is a block as a server sends it inside of the TLS connection; the first one of a
// connection comes behind the user's id.
func paddedBlock(content []byte, command byte, padding int) []byte {
	block := []byte{command, byte(len(content) >> 8), byte(len(content)), byte(padding >> 8), byte(padding)}
	return append(append(block, content...), make([]byte, padding)...)
}

// acceptVision answers the TLS handshake on conn, reads the request with the first padded block
// and returns the TLS connection with the header of the answer and the id, which go before the
// first padded block.
func acceptVision(conn net.Conn, certificate tls.Certificate) (server *tls.Conn, answer []byte, err error) {
	server = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13})
	if err = server.Handshake(); err != nil {
		return
	}
	request, err := ReadRequest(server)
	if err != nil {
		return
	}
	if _, err = server.Read(make([]byte, 16384)); err != nil {
		return
	}
	return server, append([]byte{Version, 0}, request.UUID[:]...), nil
}

// innerServerHello is as much of a TLS 1.3 ServerHello as the filter of Vision looks at.
func innerServerHello() []byte {
	hello := make([]byte, 127)
	copy(hello, []byte{22, 3, 3, 0, 122, 2, 0, 0, 118, 3, 3})
	hello[43] = 32
	copy(hello[76:], []byte{0x13, 0x01, 0, 0, 46})
	copy(hello[90:], tls13SupportedVersions)
	return hello
}

var innerClientHello = []byte{22, 3, 1, 0, 3, 1, 0, 0}

// The last padded block ends inside a record of the inner connection, the rest of that record
// follows as it is, and all of it waits in the socket when the reader comes. Whatever the first
// byte of the rest is, the reader gets what the server has sent.
func TestVisionReadBehindLastPaddedRecord(t *testing.T) {
	certificate := testCertificate(t)
	client, err := NewClient(testUser, FlowVision, logger.NOP())
	if err != nil {
		t.Fatal(err)
	}
	part := make([]byte, 1500)
	copy(part, []byte{23, 3, 3, 0x20, 0})
	rest := make([]byte, 6000)
	rand.Read(rest)
	for first := range 256 {
		rest[0] = byte(first)
		clientConn, serverConn := testPair(t)
		written := make(chan error, 1)
		go func() {
			server, answer, err := acceptVision(serverConn, certificate)
			if err == nil {
				_, err = server.Write(append(answer, paddedBlock(innerServerHello(), commandPaddingContinue, 900)...))
			}
			if err == nil {
				_, err = server.Write(paddedBlock(part, commandPaddingDirect, 100))
			}
			if err == nil {
				_, err = serverConn.Write(rest)
			}
			written <- err
		}()
		conn, err := client.DialEarlyConn(tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true}), M.ParseSocksaddr("test:443"))
		if err != nil {
			t.Fatal(err)
		}
		clientConn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err = conn.Write(innerClientHello); err != nil {
			t.Fatal(err)
		}
		if err = <-written; err != nil {
			t.Fatal(err)
		}
		want := append(append(innerServerHello(), part...), rest...)
		got := make([]byte, len(want))
		if n, err := io.ReadFull(conn, got); err != nil {
			t.Errorf("the rest begins with %#02x: %d of %d bytes, then %v", first, n, len(want), err)
		} else if !bytes.Equal(got, want) {
			t.Errorf("the rest begins with %#02x: other bytes", first)
		}
		clientConn.Close()
		serverConn.Close()
	}
}

// writeRecorder keeps every write; it stands for the TLS connection and for the one under it.
type writeRecorder struct {
	net.Conn
	writes [][]byte
}

func (r *writeRecorder) Write(p []byte) (int, error) {
	r.writes = append(r.writes, bytes.Clone(p))
	return len(p), nil
}

// uploadConn is a Vision connection that has seen the ClientHello and the ServerHello of an inner
// TLS 1.3 connection.
func uploadConn() (conn *VisionConn, outer *writeRecorder, direct *writeRecorder) {
	outer, direct = &writeRecorder{}, &writeRecorder{}
	return &VisionConn{
		Conn:           outer,
		netConn:        direct,
		logger:         logger.NOP(),
		isPadding:      true,
		isTLS:          true,
		isTLS12orAbove: true,
		enableXTLS:     true,
	}, outer, direct
}

// readBlocks takes the padding off, requires every write to be one whole block, and returns what
// was in them and the last command.
func readBlocks(t *testing.T, writes [][]byte) (content []byte, command byte) {
	for i, p := range writes {
		if command != commandPaddingContinue {
			t.Fatalf("a padded write behind the command %d", command)
		}
		if len(p) < 5 {
			t.Fatalf("write %d has %d bytes", i, len(p))
		}
		contentLen, paddingLen := int(p[1])<<8|int(p[2]), int(p[3])<<8|int(p[4])
		if len(p) != 5+contentLen+paddingLen {
			t.Fatalf("write %d has %d bytes, its block %d", i, len(p), 5+contentLen+paddingLen)
		}
		command = p[0]
		content = append(content, p[5:5+contentLen]...)
	}
	return
}

func innerRecord(content int) []byte {
	record := make([]byte, 5+content)
	rand.Read(record)
	copy(record, []byte{23, 3, 3, byte(content >> 8), byte(content)})
	return record
}

// The first data of the user comes in one piece with the end of his TLS handshake and is long
// enough for several blocks.
func TestVisionPaddedBlocksWrittenAlone(t *testing.T) {
	conn, outer, direct := uploadConn()
	data := append(append(innerRecord(53), innerRecord(4000)...), innerRecord(16384)...)
	if n, err := conn.Write(data); n != len(data) || err != nil {
		t.Fatal(n, err)
	}
	padded, command := readBlocks(t, outer.writes)
	if len(outer.writes) < 2 {
		t.Fatal("the data made one block only")
	}
	if command != commandPaddingDirect {
		t.Fatalf("the last command is %d", command)
	}
	if !bytes.Equal(append(padded, bytes.Join(direct.writes, nil)...), data) {
		t.Fatal("other bytes")
	}
}

// The padding ends behind an inner application data record that is not the client's Finished,
// however the inner stream is cut into writes: what goes out raw begins with a record.
func TestVisionPaddingEndsAtRecordEnd(t *testing.T) {
	var (
		stream []byte
		ends   = make(map[int]bool)
	)
	for i, record := range [][]byte{innerClientHello, {20, 3, 3, 0, 1, 1}, innerRecord(53), innerRecord(700), innerRecord(16401), innerRecord(16401), innerRecord(9000), innerRecord(20)} {
		stream = append(stream, record...)
		ends[len(stream)] = i > 2
	}
	run := func(cuts []int) {
		conn, outer, direct := uploadConn()
		start := 0
		for _, end := range append(cuts, len(stream)) {
			if end <= start {
				continue
			}
			if n, err := conn.Write(stream[start:end]); n != end-start || err != nil {
				t.Fatal(cuts, n, err)
			}
			start = end
		}
		padded, command := readBlocks(t, outer.writes)
		if command != commandPaddingDirect {
			t.Fatalf("%v: the last command is %d", cuts, command)
		}
		if !ends[len(padded)] {
			t.Fatalf("%v: the padding ended at %d, inside a record", cuts, len(padded))
		}
		if !bytes.Equal(append(padded, bytes.Join(direct.writes, nil)...), stream) {
			t.Fatalf("%v: other bytes", cuts)
		}
	}
	run(nil)
	for cut := 1; cut < 900; cut++ { // at every byte of the first records
		run([]int{len(innerClientHello), cut})
	}
	for range 300 {
		cuts := make([]int, 12)
		for i := range cuts {
			cuts[i] = mathRand.Intn(len(stream))
		}
		sort.Ints(cuts)
		run(cuts)
	}
}

// Where the records cannot be followed the padding ends as before: with a write that begins with
// an application data record, and for good at TLS 1.2.
func TestVisionPaddingEndsWithoutRecords(t *testing.T) {
	conn, outer, direct := uploadConn()
	data := innerRecord(1000)
	for _, p := range [][]byte{[]byte("GET / HTTP/1.1\r\n\r\n"), data[:600], data[600:]} {
		if _, err := conn.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	padded, command := readBlocks(t, outer.writes)
	if command != commandPaddingDirect || !bytes.HasSuffix(padded, data[:600]) || !bytes.Equal(bytes.Join(direct.writes, nil), data[600:]) {
		t.Fatalf("command %d behind %d bytes, then %d bytes raw", command, len(padded), len(bytes.Join(direct.writes, nil)))
	}

	conn, outer, direct = uploadConn()
	conn.enableXTLS = false
	for _, p := range [][]byte{innerClientHello, data, data} {
		if _, err := conn.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	_, command = readBlocks(t, outer.writes[:2])
	if command != commandPaddingEnd || !bytes.Equal(outer.writes[2], data) || len(direct.writes) > 0 {
		t.Fatalf("TLS 1.2 inside: command %d, %d writes, %d of them direct", command, len(outer.writes), len(direct.writes))
	}
}

// heldTLSConn is a TLS connection with a read waiter that can be held, as the engine has one:
// without the hold a call takes all complete records, which here is what makes it fail behind
// the switch.
type heldTLSConn struct {
	*tls.Conn
	options N.ReadWaitOptions
	held    bool
	waits   int
}

func (c *heldTLSConn) SetReadHold(hold bool) { c.held = hold }

func (c *heldTLSConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.options = options
	return false
}

func (c *heldTLSConn) WaitReadBuffer() (*buf.Buffer, error) {
	c.waits++
	buffer := c.options.NewBuffer()
	n, err := c.Conn.Read(buffer.FreeBytes())
	if err != nil {
		buffer.Release()
		return nil, err
	}
	buffer.Truncate(n)
	return buffer, nil
}

func (c *heldTLSConn) Upstream() any           { return c.Conn }
func (c *heldTLSConn) ReaderReplaceable() bool { return true }

// The copy loop reads a download through the read waiter, and the hold is on for as long as
// blocks are padded and no longer.
func TestVisionReadWaiterHold(t *testing.T) {
	certificate := testCertificate(t)
	client, err := NewClient(testUser, FlowVision, logger.NOP())
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 100000)
	rand.Read(body)
	// The raw data of the server begins here. heldTLSConn reads with the Read of crypto/tls, which
	// looks for an alert (21) behind the record it returns; the read waiter of the engine does not.
	body[5000] = 23
	for _, test := range []struct {
		name  string
		first []byte
		last  byte
		held  bool
	}{
		{"direct", innerServerHello(), commandPaddingDirect, true},
		{"padding end", innerServerHello(), commandPaddingEnd, false},
		{"plain inside", []byte("HTTP/1.1 200 OK\r\n\r\n"), commandPaddingEnd, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientConn, serverConn := testPair(t)
			defer serverConn.Close()
			outer := &heldTLSConn{Conn: tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true})}
			vision, err := client.DialEarlyConn(outer, M.ParseSocksaddr("test:443"))
			if err != nil {
				t.Fatal(err)
			}
			if !outer.held {
				t.Fatal("no hold on a new connection")
			}
			go func() {
				server, answer, err := acceptVision(serverConn, certificate)
				if err == nil {
					_, err = server.Write(append(answer, paddedBlock(test.first, commandPaddingContinue, 900)...))
				}
				if err == nil {
					_, err = server.Write(paddedBlock(body[:5000], test.last, 77))
				}
				var rest net.Conn = server
				if test.last == commandPaddingDirect {
					rest = serverConn
				}
				for i := 5000; i < len(body) && err == nil; i += 5000 {
					_, err = rest.Write(body[i : i+5000])
				}
				if err != nil {
					t.Error(err)
				}
				// not Close: with bytes of the client still unread that is a reset, not an end
				if rest != serverConn {
					server.CloseWrite()
				}
				serverConn.(*net.TCPConn).CloseWrite()
			}()
			clientConn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err = vision.Write(innerClientHello); err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if _, err = bufio.Copy(&got, vision); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), append(bytes.Clone(test.first), body...)) {
				t.Fatalf("other bytes, %d of %d", got.Len(), len(test.first)+len(body))
			}
			if outer.held != test.held || outer.waits == 0 {
				t.Fatalf("held %v after %d waits", outer.held, outer.waits)
			}
		})
	}
}

// A TLS connection without the hold keeps the way of before: no read waiter under Vision.
func TestVisionNoReadWaiterWithoutHold(t *testing.T) {
	client, err := NewClient(testUser, FlowVision, logger.NOP())
	if err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := testPair(t)
	defer clientConn.Close()
	defer serverConn.Close()
	vision, err := client.DialEarlyConn(tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true}), M.ParseSocksaddr("test:443"))
	if err != nil {
		t.Fatal(err)
	}
	if _, created := bufio.CreateReadWaiter(vision); created {
		t.Fatal("a read waiter without a hold")
	}
}
