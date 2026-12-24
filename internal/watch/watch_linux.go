package watch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
	"unsafe"

	"github.com/AyushCoder9/curvefew/internal/capture"
)

func swap(v uint16) uint16 { return v<<8 | v>>8 }

// Socket is an open, filtered view of the network.
type Socket struct{ fd int }

// Open needs CAP_NET_RAW, or root. Call Drop straight after.
func Open(iface string, ports []uint16) (*Socket, error) {
	ops, err := filter(ports)
	if err != nil {
		return nil, err
	}
	// Protocol 0 means nothing arrives until bind, so no packet can slip in ahead of the filter.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if errors.Is(err, syscall.EPERM) {
		return nil, errors.New("watching the network needs one permission. Run: sudo setcap cap_net_raw+ep $(which curvefew)")
	}
	if err != nil {
		return nil, err
	}
	s := &Socket{fd}
	prog := make([]syscall.SockFilter, len(ops))
	for i, o := range ops {
		prog[i] = syscall.SockFilter{Code: o.Code, Jt: o.Jt, Jf: o.Jf, K: o.K}
	}
	at := &syscall.SockaddrLinklayer{Protocol: swap(syscall.ETH_P_ALL)}
	if iface != "" {
		i, err := net.InterfaceByName(iface)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("no network interface called %q", iface)
		}
		at.Ifindex = i.Index
	}
	if err := syscall.AttachLsf(fd, prog); err != nil {
		s.Close()
		return nil, fmt.Errorf("the kernel refused the filter: %w", err)
	}
	const soRcvBufForce = 33 // works past the system limit when root, and is ignored otherwise
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 32<<20)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soRcvBufForce, 32<<20)
	tv := syscall.NsecToTimeval(int64(250 * time.Millisecond))
	if err := errors.Join(syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv), syscall.Bind(fd, at)); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Drop gives up root and every special permission, for good. The open socket keeps working.
func Drop(uid, gid int) error {
	if os.Getuid() == 0 {
		if err := errors.Join(syscall.Setgroups(nil), syscall.Setresgid(gid, gid, gid), syscall.Setresuid(uid, uid, uid)); err != nil {
			return fmt.Errorf("could not give up root: %w", err)
		}
	}
	head := struct {
		version uint32
		pid     int32
	}{0x20080522, 0}
	var none [2]struct{ effective, permitted, inheritable uint32 }
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&head)), uintptr(unsafe.Pointer(&none)), 0); e != 0 {
		return fmt.Errorf("could not give up permissions: %w", e)
	}
	const prSetNoNewPrivs = 38
	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return e
	}
	return nil
}

// Read feeds packets to the tracker until ctx ends. between runs about four times a second.
func (s *Socket) Read(ctx context.Context, t *capture.Tracker, between func()) error {
	buf := make([]byte, 256<<10)
	last := time.Now()
	for ctx.Err() == nil {
		size, _, err := syscall.Recvfrom(s.fd, buf, 0)
		now := time.Now()
		switch {
		case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
		case errors.Is(err, syscall.ENETDOWN): // an interface went away; others may still be up
		case err != nil:
			return err
		default:
			t.IP(buf[:size], now)
		}
		if now.Sub(last) > 250*time.Millisecond {
			last = now
			between()
		}
	}
	return nil
}

// Missed is how many packets the kernel threw away since the last call because this program was too slow.
func (s *Socket) Missed() uint32 {
	var st struct{ packets, drops uint32 }
	size := uint32(unsafe.Sizeof(st))
	const packetStatistics = 6
	_, _, _ = syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(s.fd), syscall.SOL_PACKET, packetStatistics, uintptr(unsafe.Pointer(&st)), uintptr(unsafe.Pointer(&size)), 0)
	return st.drops
}

// Close ends it.
func (s *Socket) Close() { _ = syscall.Close(s.fd) }
