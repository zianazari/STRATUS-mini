package mav

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	data, err := Encode(Spec{SysID: 66, CompID: 190, Seq: 7, Msg: "COMMAND_LONG", Fields: map[string]any{
		"target_system": 2, "target_component": 1, "command": "MAV_CMD_COMPONENT_ARM_DISARM",
		"param1": 0, "param2": 21196,
	}})
	if err != nil {
		t.Fatal(err)
	}
	frames, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 {
		t.Fatalf("got %d frames", len(frames))
	}
	f := frames[0]
	if f.SysID != 66 || f.CompID != 190 || f.Seq != 7 || f.Version != 2 || f.Signed {
		t.Fatalf("header: %+v", f)
	}
	if got := MsgName(f.Msg); got != "COMMAND_LONG" {
		t.Fatalf("name %q", got)
	}
	fields := Fields(f.Msg)
	if fields["command"] != "MAV_CMD_COMPONENT_ARM_DISARM" {
		t.Fatalf("command = %v", fields["command"])
	}
	if fields["param2"] != float32(21196) || fields["target_system"] != uint8(2) {
		t.Fatalf("fields = %v", fields)
	}
}

func TestTwoFramesInOneDatagram(t *testing.T) {
	a, _ := Encode(Spec{SysID: 1, CompID: 1, Seq: 1, Msg: "HEARTBEAT", Fields: map[string]any{"type": "MAV_TYPE_QUADROTOR"}})
	b, _ := Encode(Spec{SysID: 1, CompID: 1, Seq: 2, Msg: "SYS_STATUS", Fields: map[string]any{"voltage_battery": 15800}})
	frames, err := Decode(append(a, b...))
	if err != nil || len(frames) != 2 {
		t.Fatalf("frames=%d err=%v", len(frames), err)
	}
}

func TestEncodeRejectsTypos(t *testing.T) {
	if _, err := Encode(Spec{Msg: "GLOBAL_POSITION_INT", Fields: map[string]any{"latt": 1}}); err == nil {
		t.Fatal("expected error for unknown field")
	}
	if _, err := Encode(Spec{Msg: "GLOBAL_POSITON_INT"}); err == nil {
		t.Fatal("expected error for unknown message")
	}
	if _, err := Encode(Spec{Msg: "COMMAND_LONG", Fields: map[string]any{"command": "MAV_CMD_NOPE"}}); err == nil {
		t.Fatal("expected error for unknown enum value")
	}
}

func TestDecodeMalformed(t *testing.T) {
	good, _ := Encode(Spec{SysID: 1, CompID: 1, Msg: "HEARTBEAT"})
	badCRC := bytes.Clone(good)
	badCRC[len(badCRC)-1] ^= 0xff
	cases := map[string][]byte{
		"empty":      {},
		"garbage":    []byte("hello, drone"),
		"truncated":  good[:len(good)-3],
		"bad crc":    badCRC,
		"magic only": {0xfd},
	}
	for name, data := range cases {
		if _, err := Decode(data); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// A good frame followed by junk keeps the good frame and reports the junk.
	frames, err := Decode(append(bytes.Clone(good), 0x00, 0x01))
	if len(frames) != 1 || err == nil {
		t.Fatalf("frames=%d err=%v", len(frames), err)
	}
}

// FuzzDecode checks that no input can panic the decoder. `go test` runs the
// seeds; `go test -fuzz=FuzzDecode ./internal/mav` explores further.
func FuzzDecode(f *testing.F) {
	good, _ := Encode(Spec{SysID: 1, CompID: 1, Msg: "GLOBAL_POSITION_INT", Fields: map[string]any{"lat": 604518000}})
	f.Add(good)
	f.Add([]byte{0xfd, 0xff, 0, 0, 0, 1, 1, 33, 0, 0})
	f.Add([]byte{0xfe, 0x05})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Decode(data)
	})
}
