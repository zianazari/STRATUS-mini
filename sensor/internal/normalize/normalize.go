// Package normalize is the first filter: it turns a raw UDP datagram into
// one Event per MAVLink frame. A malformed datagram yields the frames decoded
// before the problem plus an error, which the pipeline sends to the dead
// letter sink.
package normalize

import (
	"fmt"

	"stratus-mini/sensor/internal/event"
	"stratus-mini/sensor/internal/mav"
)

// Normalize decodes p into events.
func Normalize(p event.Packet) ([]event.Event, error) {
	frames, err := mav.Decode(p.Data)
	events := make([]event.Event, 0, len(frames))
	for i, f := range frames {
		events = append(events, event.Event{
			ID:      fmt.Sprintf("%d-%d-%d-%d-%d", f.SysID, f.CompID, f.Seq, p.TS.UnixNano(), i),
			TS:      p.TS,
			SrcIP:   p.Src.Addr().Unmap().String(),
			SrcPort: int(p.Src.Port()),
			Version: f.Version,
			Signed:  f.Signed,
			SysID:   int(f.SysID),
			CompID:  int(f.CompID),
			Seq:     int(f.Seq),
			MsgID:   int(f.MsgID),
			Msg:     mav.MsgName(f.Msg),
			Fields:  mav.Fields(f.Msg),
		})
	}
	return events, err
}
