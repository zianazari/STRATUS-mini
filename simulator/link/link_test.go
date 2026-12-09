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
