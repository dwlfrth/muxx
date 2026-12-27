package moxio

import (
	"bufio"
	"bytes"
	"net"
)

type prefixConn struct {
	prefix *bytes.Reader
	net.Conn
}

// PrefixConn returns a connection from which the data already buffered in br is
// read first, followed by data from conn. Data is moved out of br. For starting
// TLS or compression after commands were read through br: the client may already
// have sent the start of the next layer.
func PrefixConn(conn net.Conn, br *bufio.Reader) net.Conn {
	n := br.Buffered()
	if n == 0 {
		return conn
	}
	buf, _ := br.Peek(n) // Cannot fail, the data is buffered.
	c := &prefixConn{bytes.NewReader(bytes.Clone(buf)), conn}
	br.Discard(n)
	return c
}

func (c *prefixConn) Read(buf []byte) (int, error) {
	if c.prefix.Len() > 0 {
		return c.prefix.Read(buf)
	}
	return c.Conn.Read(buf)
}
