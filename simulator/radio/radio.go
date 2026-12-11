// Package radio emulates the swarm's shared radio channel for PX4 SITL.
//
// MAVLink telemetry radios are a broadcast medium: every station in range
// hears every other one. The hub reproduces that over UDP. Each datagram
// from one participant (a PX4 instance, the ground station, an attacker) is
// sent to every other participant it has heard recently, and a copy goes to
// the sensor, which is how a passive tap on a real radio link behaves.
//
// It also solves a PX4 detail: PX4 latches onto one UDP partner and sends
// its telemetry only there. Every PX4 instance is started with the hub as
// its partner (mavlink start -t), so nobody, the ground station included,
// can steal the telemetry away from the sensor.
//
// The copy to the sensor leaves from one socket per original sender, so the
// sensor still sees a separate source port per station; the source IP is
// the hub's (the same limitation as Docker's port forwarding).
package radio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// Options configure the hub.
type Options struct {
	Listen  string        // address the participants send to, e.g. ":14550"
	Tap     string        // sensor UDP address; "" = no copy
	PeerTTL time.Duration // a participant silent this long is forgotten
	MaxPeer int           // upper bound on remembered participants (an attacker can invent many)
	Log     io.Writer
}

// Stats are the hub's counters.
type Stats struct {
	Received, Forwarded, Tapped, Errors atomic.Uint64
}

type peer struct {
	lastSeen time.Time
	tap      *net.UDPConn // this participant's socket towards the sensor
}

// Hub is the radio channel.
type Hub struct {
	o     Options
	conn  *net.UDPConn
	peers map[netip.AddrPort]*peer
	tap   *net.UDPAddr
	// overflow is the shared tap socket for senders the table had no room for.
	overflow *net.UDPConn
	Stats    Stats
}

// Listen opens the hub's socket.
func Listen(o Options) (*Hub, error) {
	if o.PeerTTL == 0 {
		o.PeerTTL = 10 * time.Second
	}
	if o.MaxPeer == 0 {
		o.MaxPeer = 64
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	la, err := net.ResolveUDPAddr("udp", o.Listen)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", la)
	if err != nil {
		return nil, err
	}
	h := &Hub{o: o, conn: conn, peers: map[netip.AddrPort]*peer{}}
	if o.Tap != "" {
		if h.tap, err = net.ResolveUDPAddr("udp", o.Tap); err != nil {
			conn.Close()
			return nil, fmt.Errorf("tap %s: %w", o.Tap, err)
		}
	}
	return h, nil
}

// Addr is the address the hub listens on.
func (h *Hub) Addr() net.Addr { return h.conn.LocalAddr() }

// Run relays datagrams until ctx is cancelled. Run is single-threaded, so
// the peer table needs no lock.
func (h *Hub) Run(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		h.conn.Close()
	}()
	defer h.closeTaps()
	buf := make([]byte, 65535)
	lastSweep := time.Now()
	for {
		n, src, err := h.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			h.Stats.Errors.Add(1)
			continue
		}
		now := time.Now()
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		h.Stats.Received.Add(1)
		data := buf[:n]

		p := h.peers[src]
		if p == nil {
			if len(h.peers) >= h.o.MaxPeer {
				h.sweep(now)
			}
			if len(h.peers) < h.o.MaxPeer {
				p = &peer{}
				h.peers[src] = p
				fmt.Fprintf(h.o.Log, "radio: new station %s (%d on the channel)\n", src, len(h.peers))
			}
		}
		if p != nil {
			p.lastSeen = now
		}

		for addr, q := range h.peers {
			if addr == src || now.Sub(q.lastSeen) > h.o.PeerTTL {
				continue
			}
			if _, err := h.conn.WriteToUDPAddrPort(data, addr); err != nil {
				h.Stats.Errors.Add(1)
			} else {
				h.Stats.Forwarded.Add(1)
			}
		}
		h.copyToSensor(p, data)

		if now.Sub(lastSweep) > h.o.PeerTTL {
			h.sweep(now)
			h.resolveTap()
			lastSweep = now
		}
	}
}

// copyToSensor sends data to the sensor from the sender's own tap socket.
// A sender the table had no room for shares a fallback socket.
func (h *Hub) copyToSensor(p *peer, data []byte) {
	if h.tap == nil {
		return
	}
	var c *net.UDPConn
	if p != nil {
		if p.tap == nil {
			conn, err := net.DialUDP("udp", nil, h.tap)
			if err != nil {
				h.Stats.Errors.Add(1)
				return
			}
			p.tap = conn
		}
		c = p.tap
	} else {
		c = h.overflowTap()
		if c == nil {
			return
		}
	}
	// A sensor that is not up yet makes connected UDP sockets report
	// "connection refused" on a later write; that is not our problem.
	if _, err := c.Write(data); err != nil {
		h.Stats.Errors.Add(1)
		return
	}
	h.Stats.Tapped.Add(1)
}

func (h *Hub) overflowTap() *net.UDPConn {
	if h.overflow == nil {
		c, err := net.DialUDP("udp", nil, h.tap)
		if err != nil {
			return nil
		}
		h.overflow = c
	}
	return h.overflow
}

// resolveTap looks the sensor up again: a recreated sensor container gets a
// new IP address under the same name. On a change every tap socket is
// closed and redialled on its next datagram.
func (h *Hub) resolveTap() {
	if h.tap == nil {
		return
	}
	a, err := net.ResolveUDPAddr("udp", h.o.Tap)
	if err != nil || (a.IP.Equal(h.tap.IP) && a.Port == h.tap.Port) {
		return
	}
	fmt.Fprintf(h.o.Log, "radio: sensor moved from %s to %s\n", h.tap, a)
	h.tap = a
	for _, p := range h.peers {
		if p.tap != nil {
			p.tap.Close()
			p.tap = nil
		}
	}
	if h.overflow != nil {
		h.overflow.Close()
		h.overflow = nil
	}
}

func (h *Hub) sweep(now time.Time) {
	for addr, p := range h.peers {
		if now.Sub(p.lastSeen) > h.o.PeerTTL {
			if p.tap != nil {
				p.tap.Close()
			}
			delete(h.peers, addr)
		}
	}
}

func (h *Hub) closeTaps() {
	for _, p := range h.peers {
		if p.tap != nil {
			p.tap.Close()
		}
	}
	if h.overflow != nil {
		h.overflow.Close()
	}
}
