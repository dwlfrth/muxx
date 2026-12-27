package moxio

import (
	"bufio"
	"io"
	"net"
	"testing"
)

// TestPrefixConn checks that reading continues with the connection after the
// buffered data: it returned EOF first, failing the TLS handshake of a client that
// sent its first TLS message together with STARTTLS.
func TestPrefixConn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		defer b.Close()
		b.Write([]byte("starttls\r\nbuffered"))
		b.Write([]byte("more"))
	}()

	br := bufio.NewReader(a)
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatalf("read line: %v", err)
	}
	conn := PrefixConn(a, br)
	buf := make([]byte, 5)
	for _, exp := range []string{"buffe", "red", "more"} {
		n, err := conn.Read(buf)
		if err != nil || string(buf[:n]) != exp {
			t.Fatalf("got %q, %v, expected %q", buf[:n], err, exp)
		}
	}
	if _, err := conn.Read(buf); err != io.EOF {
		t.Fatalf("got %v, expected eof", err)
	}
	if conn := PrefixConn(a, br); conn != a {
		t.Fatalf("got %v, expected original connection without buffered data", conn)
	}
}
