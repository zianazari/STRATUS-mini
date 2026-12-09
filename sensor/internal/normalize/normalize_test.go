package normalize

import (
	"net/netip"
	"testing"
	"time"

	"stratus-mini/sensor/internal/event"
	"stratus-mini/sensor/internal/mav"
)

func TestNormalize(t *testing.T) {
	data, err := mav.Encode(mav.Spec{SysID: 3, CompID: 1, Seq: 200, Msg: "GLOBAL_POSITION_INT",
		Fields: map[string]any{"time_boot_ms": 1000, "lat": 604518000, "lon": 222666000, "vx": 800}})
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	evs, err := Normalize(event.Packet{TS: ts, Src: netip.MustParseAddrPort("10.0.0.13:14551"), Data: data})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 {
		t.Fatalf("got %d events", len(evs))
	}
	ev := evs[0]
	if ev.SysID != 3 || ev.Seq != 200 || ev.Msg != "GLOBAL_POSITION_INT" || ev.MsgID != 33 ||
		ev.SrcIP != "10.0.0.13" || ev.SrcPort != 14551 || !ev.TS.Equal(ts) {
		t.Fatalf("event: %+v", ev)
	}
	if ev.Fields["lat"] != int32(604518000) || ev.Fields["vx"] != int16(800) {
		t.Fatalf("fields: %v", ev.Fields)
	}
}

func TestNormalizeMalformed(t *testing.T) {
	evs, err := Normalize(event.Packet{TS: time.Now(), Src: netip.MustParseAddrPort("127.0.0.1:1"), Data: []byte{0xfd, 0x09}})
	if err == nil || len(evs) != 0 {
		t.Fatalf("evs=%d err=%v", len(evs), err)
	}
}
