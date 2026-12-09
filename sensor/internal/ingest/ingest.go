// Package ingest receives MAVLink over UDP. It only copies datagrams into
// the pipeline: no parsing here, so a hostile packet cannot stall or crash
// the receive loop. When the pipeline falls behind (for example during a
// flood) datagrams are dropped and counted rather than queued without bound.
//
// Deployment note: a real sensor would sit on a mirrored link (a SPAN port,
// or a mavlink-router endpoint that copies traffic) so it sees the swarm's
// telemetry and the ground station's commands without being in their path.
package ingest

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"stratus-mini/sensor/internal/event"
)

// Stats are the receive counters.
type Stats struct {
	Packets atomic.Uint64
	Bytes   atomic.Uint64
	Dropped atomic.Uint64
}

// Listener reads datagrams from a UDP socket.
type Listener struct {
	conn  *net.UDPConn
	Stats Stats
}

// Listen opens the socket, e.g. ":14550" (the usual ground-station port).
func Listen(addr string) (*Listener, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(4 << 20)
	return &Listener{conn: conn}, nil
}

// Addr is the bound address (useful when listening on port 0 in tests).
func (l *Listener) Addr() net.Addr { return l.conn.LocalAddr() }

// Run reads until ctx is cancelled, sending each datagram to out without
// blocking. It closes out when it returns.
func (l *Listener) Run(ctx context.Context, out chan<- event.Packet) error {
	defer close(out)
	go func() {
		<-ctx.Done()
		_ = l.conn.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, src, err := l.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue // transient errors (e.g. ICMP-induced) must not stop the sensor
		}
		l.Stats.Packets.Add(1)
		l.Stats.Bytes.Add(uint64(n))
		p := event.Packet{TS: time.Now().UTC(), Src: src, Data: append([]byte(nil), buf[:n]...)}
		select {
		case out <- p:
		default:
			l.Stats.Dropped.Add(1)
		}
	}
}
