// Package link sends MAVLink 2 frames over UDP, one socket per simulated
// system, so each drone has its own source port like a real radio bridge.
// The sequence number is under our control so scenarios can replay or
// reorder it (M2).
package link

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/bluenviron/gomavlib/v4/pkg/dialect"
	"github.com/bluenviron/gomavlib/v4/pkg/dialects/common"
	"github.com/bluenviron/gomavlib/v4/pkg/frame"
	"github.com/bluenviron/gomavlib/v4/pkg/message"
)

var dialectRW = func() *dialect.ReadWriter {
	rw := &dialect.ReadWriter{Dialect: common.Dialect}
	if err := rw.Initialize(); err != nil {
		panic(err)
	}
	return rw
}()

// Sender is one MAVLink system's link.
type Sender struct {
	SysID, CompID uint8
	Seq           uint8 // next sequence number
	conn          net.Conn
}

// Dial opens a UDP socket towards target ("host:port").
func Dial(target string, sysID, compID uint8) (*Sender, error) {
	conn, err := net.Dial("udp", target)
	if err != nil {
		return nil, err
	}
	return &Sender{SysID: sysID, CompID: compID, conn: conn}, nil
}

// FromConn wraps an open socket.
func FromConn(conn net.Conn, sysID, compID uint8) *Sender {
	return &Sender{SysID: sysID, CompID: compID, conn: conn}
}

// Send writes msg with the next sequence number.
func (s *Sender) Send(msg message.Message) error {
	b, err := Encode(s.SysID, s.CompID, s.Seq, msg)
	if err != nil {
		return err
	}
	s.Seq++ // wraps 255 -> 0, as in MAVLink
	return s.Raw(b)
}

// Raw writes bytes as one datagram, unchanged.
func (s *Sender) Raw(b []byte) error {
	_, err := s.conn.Write(b)
	return err
}

// Close closes the socket.
func (s *Sender) Close() error { return s.conn.Close() }

// LocalAddr is the socket's source address.
func (s *Sender) LocalAddr() string { return s.conn.LocalAddr().String() }

// Encode wraps msg in a MAVLink 2 frame with a valid checksum.
func Encode(sysID, compID, seq uint8, msg message.Message) ([]byte, error) {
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

// Frame is one decoded MAVLink frame.
type Frame struct {
	SysID, CompID, Seq uint8
	Msg                message.Message // *message.MessageRaw if the ID is not in the dialect
}

// Decode parses the frames in one datagram, stopping at the first error.
func Decode(data []byte) ([]Frame, error) {
	r := &frame.Reader{BufByteReader: bufio.NewReaderSize(bytes.NewReader(data), 512), DialectRW: dialectRW}
	if err := r.Initialize(); err != nil {
		return nil, err
	}
	var out []Frame
	for {
		fr, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, Frame{SysID: fr.GetSystemID(), CompID: fr.GetComponentID(),
			Seq: fr.GetSequenceNumber(), Msg: fr.GetMessage()})
	}
}
