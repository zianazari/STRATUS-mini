package link

import (
	"net"
	"testing"
	"time"

	"github.com/bluenviron/gomavlib/v4/pkg/dialects/common"
)

func TestSendIncrementsAndWrapsSeq(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s, err := Dial(pc.LocalAddr().String(), 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Seq = 255
	for range 2 {
		if err := s.Send(&common.MessageHeartbeat{Type: common.MAV_TYPE_QUADROTOR}); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 512)
	var seqs []byte
	for range 2 {
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		// MAVLink 2 header: magic, len, incompat, compat, seq, sysid, compid
		if buf[0] != 0xfd || buf[5] != 3 || n < 12 {
			t.Fatalf("bad frame % x", buf[:n])
		}
		seqs = append(seqs, buf[4])
	}
	if seqs[0] != 255 || seqs[1] != 0 {
		t.Fatalf("seqs = %v", seqs)
	}
}

func TestDecodeRoundTrip(t *testing.T) {
	a, _ := Encode(3, 1, 7, &common.MessageHeartbeat{Type: common.MAV_TYPE_QUADROTOR})
	b, _ := Encode(255, 190, 9, &common.MessageCommandAck{Command: common.MAV_CMD_NAV_LAND})
	frames, err := Decode(append(a, b...))
	if err != nil || len(frames) != 2 {
		t.Fatalf("frames %d, err %v", len(frames), err)
	}
	if f := frames[1]; f.SysID != 255 || f.CompID != 190 || f.Seq != 9 {
		t.Fatalf("second frame %+v", f)
	}
	if _, ok := frames[0].Msg.(*common.MessageHeartbeat); !ok {
		t.Fatalf("first frame is %T", frames[0].Msg)
	}
	if _, err := Decode([]byte("not mavlink")); err == nil {
		t.Fatal("garbage decoded without error")
	}
}
