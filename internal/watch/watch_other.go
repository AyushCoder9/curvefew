//go:build !linux

package watch

import (
	"context"
	"errors"

	"github.com/AyushCoder9/curvefew/internal/capture"
)

// Socket is only available on Linux.
type Socket struct{}

var errLinux = errors.New("watch works on Linux only. Elsewhere, save a capture with tcpdump or Wireshark and use: curvefew record capture.pcap")

func Open(string, []uint16) (*Socket, error)                         { return nil, errLinux }
func Drop(int, int) error                                            { return errLinux }
func (*Socket) Read(context.Context, *capture.Tracker, func()) error { return errLinux }
func (*Socket) Missed() uint32                                       { return 0 }
func (*Socket) Close()                                               {}
