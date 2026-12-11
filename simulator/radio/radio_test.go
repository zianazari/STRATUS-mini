package radio

import (
	"context"
	"net"
	"testing"
	"time"
)

func listen(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func recv(t *testing.T, c *net.UDPConn) (string, *net.UDPAddr) {
	t.Helper()
	buf := make([]byte, 100)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := c.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("%s: %v", c.LocalAddr(), err)
	}
	return string(buf[:n]), from
}

func noRecv(t *testing.T, c *net.UDPConn) {
	t.Helper()
	buf := make([]byte, 100)
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := c.ReadFromUDP(buf); err == nil {
		t.Fatalf("%s got %q, want nothing", c.LocalAddr(), buf[:n])
	}
}

// Every station hears every other one, never itself, and the sensor gets a
// copy of everything from a separate source port per station.
func TestBroadcastAndTap(t *testing.T) {
	sensor := listen(t)
	h, err := Listen(Options{Listen: "127.0.0.1:0", Tap: sensor.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	defer func() { cancel(); <-done }()

	hub := h.Addr().(*net.UDPAddr)
	a, b := listen(t), listen(t)
	send := func(c *net.UDPConn, s string) {
		if _, err := c.WriteToUDP([]byte(s), hub); err != nil {
			t.Fatal(err)
		}
	}

	send(a, "hello from a") // b is not known yet
	if got, _ := recv(t, sensor); got != "hello from a" {
		t.Fatalf("sensor got %q", got)
	}
	noRecv(t, a)

	send(b, "hello from b")
	if got, _ := recv(t, a); got != "hello from b" {
		t.Fatalf("a got %q", got)
	}
	_, tapB := recv(t, sensor)
	noRecv(t, b)

	send(a, "again from a")
	if got, from := recv(t, b); got != "again from a" || from.Port != hub.Port {
		t.Fatalf("b got %q from %v, want it from the hub %v", got, from, hub)
	}
	_, tapA := recv(t, sensor)
	if tapA.Port == tapB.Port {
		t.Fatalf("a and b reach the sensor from the same port %d", tapA.Port)
	}
	if h.Stats.Received.Load() != 3 || h.Stats.Tapped.Load() != 3 || h.Stats.Forwarded.Load() != 2 {
		t.Fatalf("stats: received %d tapped %d forwarded %d", h.Stats.Received.Load(), h.Stats.Tapped.Load(), h.Stats.Forwarded.Load())
	}
}

// A station that has gone quiet is no longer sent to.
func TestPeerExpiry(t *testing.T) {
	h, err := Listen(Options{Listen: "127.0.0.1:0", PeerTTL: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	defer func() { cancel(); <-done }()
	hub := h.Addr().(*net.UDPAddr)

	a, b := listen(t), listen(t)
	_, _ = a.WriteToUDP([]byte("a"), hub)
	time.Sleep(500 * time.Millisecond)
	_, _ = b.WriteToUDP([]byte("b"), hub)
	noRecv(t, a)
}
