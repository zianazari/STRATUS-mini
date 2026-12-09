// Package mav wraps gomavlib's low-level frame codec for the sensor.
//
// MAVLink in one paragraph: every packet ("frame") carries a header with the
// sender's system ID (which vehicle or ground station, 1-255), component ID
// (which part of it: autopilot, camera, ...), a one-byte sequence number that
// the sender increments per packet, and a message ID. The payload is a fixed
// binary struct defined in an XML "dialect"; we use the "common" dialect, which
// contains HEARTBEAT, GLOBAL_POSITION_INT, SYS_STATUS, COMMAND_LONG and so on.
// A CRC over the frame (seeded with a per-message "CRC extra" byte) detects
// corruption. MAVLink 2 can also sign frames, but signing is optional and many
// fleets run without it, which is what makes spoofing and injection possible.
//
// This package decodes raw datagrams into frames, turns decoded messages into
// plain maps with the MAVLink field names (snake_case, enums as their names),
// and does the reverse for test fixtures, so fixtures go through the same
// binary decoder as live traffic.
package mav

import (
	"bufio"
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/bluenviron/gomavlib/v4/pkg/dialect"
	"github.com/bluenviron/gomavlib/v4/pkg/dialects/common"
	"github.com/bluenviron/gomavlib/v4/pkg/frame"
	"github.com/bluenviron/gomavlib/v4/pkg/message"
)

var (
	dialectRW *dialect.ReadWriter
	byName    = map[string]reflect.Type{} // "GLOBAL_POSITION_INT" -> MessageGlobalPositionInt
	upper     = regexp.MustCompile("([A-Z])")
)

func init() {
	dialectRW = &dialect.ReadWriter{Dialect: common.Dialect}
	if err := dialectRW.Initialize(); err != nil {
		panic(fmt.Sprintf("mav: common dialect: %v", err))
	}
	for _, m := range common.Dialect.Messages {
		t := reflect.TypeOf(m).Elem()
		byName[MsgName(m)] = t
	}
}

// Frame is one decoded MAVLink frame.
type Frame struct {
	Version int // 1 or 2
	Signed  bool
	SysID   uint8
	CompID  uint8
	Seq     uint8
	MsgID   uint32
	Msg     message.Message // *message.MessageRaw if the ID is not in the dialect
}

// Decode parses every frame in a UDP datagram. It returns the frames decoded
// before the first error together with that error: a datagram with a bad CRC
// or a truncated frame is reported, never silently skipped, and never panics.
func Decode(data []byte) ([]Frame, error) {
	r := &frame.Reader{BufByteReader: bufio.NewReaderSize(bytes.NewReader(data), 512), DialectRW: dialectRW}
	if err := r.Initialize(); err != nil {
		return nil, err
	}
	var out []Frame
	for {
		fr, err := r.Read()
		if errors.Is(err, io.EOF) {
			if len(out) == 0 {
				return nil, errors.New("empty datagram")
			}
			return out, nil
		}
		if err != nil {
			return out, err
		}
		f := Frame{SysID: fr.GetSystemID(), CompID: fr.GetComponentID(), Seq: fr.GetSequenceNumber(),
			MsgID: fr.GetMessage().GetID(), Msg: fr.GetMessage(), Version: 1}
		if v2, ok := fr.(*frame.V2Frame); ok {
			f.Version = 2
			f.Signed = v2.Signature != nil
		}
		out = append(out, f)
	}
}

// MsgName returns the MAVLink name of a message, e.g. "GLOBAL_POSITION_INT",
// or "UNKNOWN" for a message ID that is not in the dialect.
func MsgName(m message.Message) string {
	if _, raw := m.(*message.MessageRaw); raw {
		return "UNKNOWN"
	}
	n := reflect.TypeOf(m).Elem().Name()
	n = strings.TrimPrefix(n, "Message")
	return strings.ToUpper(upper.ReplaceAllString(n, "_${1}")[1:])
}

// fieldName is the MAVLink field name of a struct field (gomavlib's own rule).
func fieldName(f reflect.StructField) string {
	if n := f.Tag.Get("mavname"); n != "" {
		return n
	}
	return strings.ToLower(upper.ReplaceAllString(f.Name, "_${1}")[1:])
}

// Fields returns the message payload as a map keyed by MAVLink field name.
// Enums become their symbolic names ("MAV_CMD_COMPONENT_ARM_DISARM"), so
// rules can match on them without magic numbers.
func Fields(m message.Message) map[string]any {
	if _, raw := m.(*message.MessageRaw); raw {
		return nil
	}
	v := reflect.ValueOf(m).Elem()
	t := v.Type()
	out := make(map[string]any, t.NumField())
	for i := range t.NumField() {
		sf := t.Field(i)
		fv := v.Field(i)
		if sf.Tag.Get("mavenum") != "" {
			if tm, ok := fv.Interface().(encoding.TextMarshaler); ok {
				if b, err := tm.MarshalText(); err == nil {
					out[fieldName(sf)] = string(b)
					continue
				}
			}
		}
		out[fieldName(sf)] = fv.Interface()
	}
	return out
}

// Spec describes a frame to encode (used by fixtures and tests).
type Spec struct {
	SysID  uint8
	CompID uint8
	Seq    uint8
	Msg    string
	Fields map[string]any
}

// NewMessage builds a dialect message from its MAVLink name and fields.
// Unknown names and unknown fields are errors, so a typo in a fixture fails
// loudly instead of silently encoding a zero.
func NewMessage(name string, fields map[string]any) (message.Message, error) {
	t, ok := byName[name]
	if !ok {
		return nil, fmt.Errorf("unknown MAVLink message %q", name)
	}
	goNames := map[string]string{}
	for i := range t.NumField() {
		goNames[fieldName(t.Field(i))] = t.Field(i).Name
	}
	byGo := map[string]any{}
	var unknown []string
	for k, v := range fields {
		g, ok := goNames[k]
		if !ok {
			unknown = append(unknown, k)
			continue
		}
		byGo[g] = v
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("%s has no field(s) %v", name, unknown)
	}
	// JSON round trip: numbers land in the right integer types and enum
	// names are parsed by gomavlib's UnmarshalText.
	b, err := json.Marshal(byGo)
	if err != nil {
		return nil, err
	}
	ptr := reflect.New(t)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(ptr.Interface()); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return ptr.Interface().(message.Message), nil
}

// Encode builds a MAVLink 2 frame with an explicit sequence number.
func Encode(s Spec) ([]byte, error) {
	msg, err := NewMessage(s.Msg, s.Fields)
	if err != nil {
		return nil, err
	}
	return EncodeMessage(s.SysID, s.CompID, s.Seq, msg)
}

// EncodeMessage wraps msg in a MAVLink 2 frame with a valid checksum.
func EncodeMessage(sysID, compID, seq uint8, msg message.Message) ([]byte, error) {
	mp := dialectRW.GetMessage(msg.GetID())
	if mp == nil {
		return nil, fmt.Errorf("message id %d is not in the dialect", msg.GetID())
	}
	fr := &frame.V2Frame{SequenceNumber: seq, SystemID: sysID, ComponentID: compID, Message: mp.Write(msg, true)}
	fr.Checksum = fr.GenerateChecksum(mp.CRCExtra())
	var buf bytes.Buffer
	w := &frame.Writer{ByteWriter: &buf, DialectRW: dialectRW}
	if err := w.Initialize(); err != nil {
		return nil, err
	}
	if err := w.Write(fr); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
