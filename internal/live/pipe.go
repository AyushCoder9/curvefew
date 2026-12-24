package live

import (
	"io"
	"net"
	"sync"
	"time"
)

// stream is one direction of an in-memory connection. Unlike net.Pipe it buffers, because a TLS server
// may write several messages before it reads our answer to the first.
type stream struct {
	mu     sync.Mutex
	ready  sync.Cond
	buf    []byte
	closed bool
}

func newStream() *stream { s := &stream{}; s.ready.L = &s.mu; return s }

func (s *stream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.buf) == 0 {
		if s.closed {
			return 0, io.EOF
		}
		s.ready.Wait()
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func (s *stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, io.ErrClosedPipe
	}
	s.buf = append(s.buf, p...)
	s.ready.Broadcast()
	return len(p), nil
}

func (s *stream) close() {
	s.mu.Lock()
	s.closed = true
	s.ready.Broadcast()
	s.mu.Unlock()
}

type memConn struct{ in, out *stream }

func (c memConn) Read(p []byte) (int, error)       { return c.in.Read(p) }
func (c memConn) Write(p []byte) (int, error)      { return c.out.Write(p) }
func (c memConn) Close() error                     { c.in.close(); c.out.close(); return nil }
func (c memConn) LocalAddr() net.Addr              { return memAddr{} }
func (c memConn) RemoteAddr() net.Addr             { return memAddr{} }
func (c memConn) SetDeadline(time.Time) error      { return nil }
func (c memConn) SetReadDeadline(time.Time) error  { return nil }
func (c memConn) SetWriteDeadline(time.Time) error { return nil }

type memAddr struct{}

func (memAddr) Network() string { return "memory" }
func (memAddr) String() string  { return "memory" }

func memPipe() (client, server net.Conn) {
	a, b := newStream(), newStream()
	return memConn{in: b, out: a}, memConn{in: a, out: b}
}
