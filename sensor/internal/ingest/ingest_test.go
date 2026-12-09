package ingest

import (
	"context"
	"net"
	"testing"
	"time"

	"stratus-mini/sensor/internal/event"
)

func TestReceiveAndDrop(t *testing.T) {
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan event.Packet, 1) // room for one: the rest must be dropped, not block
	done := make(chan error)
	go func() { done <- l.Run(ctx, out) }()

	conn, err := net.Dial("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"one", "two", "three"} {
		if _, err := conn.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for l.Stats.Packets.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	p := <-out
	if string(p.Data) != "one" || !p.Src.Addr().IsLoopback() {
		t.Fatalf("packet %q from %v", p.Data, p.Src)
	}
	if l.Stats.Packets.Load() != 3 || l.Stats.Dropped.Load() != 2 {
		t.Fatalf("packets=%d dropped=%d", l.Stats.Packets.Load(), l.Stats.Dropped.Load())
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, open := <-out; open {
		t.Fatal("out should be closed")
	}
}
