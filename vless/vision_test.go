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
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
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
