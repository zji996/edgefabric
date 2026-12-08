package edgemux

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// HeaderSize is the fixed 9-byte frame header length:
	// type (1B) | flags (1B) | stream_id (4B) | payload_len (2B) | credit_hint (1B).
	HeaderSize = 9

	// MaxPayloadLen is the maximum allowed frame payload size (32 KiB).
	MaxPayloadLen = 32 * 1024

	protocolVersion = 1
)

// FrameType identifies the type of an edgemux frame.
type FrameType uint8

const (
	FrameHello        FrameType = 0x01
	FrameHelloAck     FrameType = 0x02
	FramePing         FrameType = 0x03
	FramePong         FrameType = 0x04
	FrameWindowUpdate FrameType = 0x05
	FrameOpen         FrameType = 0x06
	FrameOpenAck      FrameType = 0x07
	FrameData         FrameType = 0x08
	FrameReset        FrameType = 0x09
	FrameEDG2OK       FrameType = 0x0A
	FrameEDG2Missing  FrameType = 0x0B
	FrameReframeData  FrameType = 0x0C
	FrameRouteSync    FrameType = 0x0D
	FrameDrain        FrameType = 0x0E
)

func (t FrameType) String() string {
	switch t {
	case FrameHello:
		return "HELLO"
	case FrameHelloAck:
		return "HELLO_ACK"
	case FramePing:
		return "PING"
	case FramePong:
		return "PONG"
	case FrameWindowUpdate:
		return "WINDOW_UPDATE"
	case FrameOpen:
		return "OPEN"
	case FrameOpenAck:
		return "OPEN_ACK"
	case FrameData:
		return "DATA"
	case FrameReset:
		return "RESET"
	case FrameEDG2OK:
		return "EDG2_OK"
	case FrameEDG2Missing:
		return "EDG2_MISSING"
	case FrameReframeData:
		return "REFRAME_DATA"
	case FrameRouteSync:
		return "ROUTE_SYNC"
	case FrameDrain:
		return "DRAIN"
	default:
		return fmt.Sprintf("FRAME(0x%02x)", uint8(t))
	}
}

// Frame flags bitmask.
const (
	FlagFIN     uint8 = 1 << 0
	FlagShadow  uint8 = 1 << 1
	FlagUpgrade uint8 = 1 << 2
	FlagEDG2    uint8 = 1 << 3
)

// IsControlFrame reports whether t belongs to the high-priority control queue.
// DATA and REFRAME_DATA belong to the normal-priority data queue.
func IsControlFrame(t FrameType) bool {
	switch t {
	case FrameData, FrameReframeData:
		return false
	default:
		return true
	}
}

// Header represents the fixed 9-byte edgemux frame header.
type Header struct {
	Type       FrameType
	Flags      uint8
	StreamID   uint32
	PayloadLen uint16
	CreditHint uint8
}

// Frame combines a Header with its payload bytes.
type Frame struct {
	Header  Header
	Payload []byte
}

// EncodeHeader encodes h into the first 9 bytes of dst in big-endian order.
func EncodeHeader(dst []byte, h Header) error {
	if len(dst) < HeaderSize {
		return ErrInvalidHeader
	}
	if int(h.PayloadLen) > MaxPayloadLen {
		return ErrFrameTooLarge
	}
	dst[0] = byte(h.Type)
	dst[1] = h.Flags
	binary.BigEndian.PutUint32(dst[2:6], h.StreamID)
	binary.BigEndian.PutUint16(dst[6:8], h.PayloadLen)
	dst[8] = h.CreditHint
	return nil
}

// DecodeHeader decodes a 9-byte big-endian frame header from src.
func DecodeHeader(src []byte) (Header, error) {
	if len(src) < HeaderSize {
		return Header{}, ErrInvalidHeader
	}
	h := Header{
		Type:       FrameType(src[0]),
		Flags:      src[1],
		StreamID:   binary.BigEndian.Uint32(src[2:6]),
		PayloadLen: binary.BigEndian.Uint16(src[6:8]),
		CreditHint: src[8],
	}
	if int(h.PayloadLen) > MaxPayloadLen {
		return Header{}, ErrFrameTooLarge
	}
	return h, nil
}

// ReadFrame reads a single frame from r and validates its header.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdrBuf [HeaderSize]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		return Frame{}, err
	}
	h, err := DecodeHeader(hdrBuf[:])
	if err != nil {
		return Frame{}, err
	}
	var payload []byte
	if h.PayloadLen > 0 {
		payload = make([]byte, h.PayloadLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{Header: h, Payload: payload}, nil
}

// WriteFrame encodes and writes a single frame to w.
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxPayloadLen {
		return ErrFrameTooLarge
	}
	f.Header.PayloadLen = uint16(len(f.Payload))
	buf := make([]byte, HeaderSize+len(f.Payload))
	if err := EncodeHeader(buf[:HeaderSize], f.Header); err != nil {
		return err
	}
	copy(buf[HeaderSize:], f.Payload)
	_, err := w.Write(buf)
	return err
}

// encodeHelloPayload packs version (1B) | flags (1B) | initialWindow (4B) | userPayload.
func encodeHelloPayload(initialWindow uint32, userPayload []byte) ([]byte, error) {
	if 6+len(userPayload) > MaxPayloadLen {
		return nil, ErrFrameTooLarge
	}
	buf := make([]byte, 6+len(userPayload))
	buf[0] = protocolVersion
	buf[1] = 0
	binary.BigEndian.PutUint32(buf[2:6], initialWindow)
	copy(buf[6:], userPayload)
	return buf, nil
}

func decodeHelloPayload(payload []byte) (version uint8, initialWindow uint32, userPayload []byte, err error) {
	if len(payload) < 6 {
		return 0, 0, nil, ErrInvalidFrame
	}
	version = payload[0]
	if version != protocolVersion {
		return 0, 0, nil, ErrProtocol
	}
	initialWindow = binary.BigEndian.Uint32(payload[2:6])
	if len(payload) > 6 {
		userPayload = make([]byte, len(payload)-6)
		copy(userPayload, payload[6:])
	}
	return version, initialWindow, userPayload, nil
}

// encodeOpenPayload packs initialRecvWindow (4B) | metadata.
func encodeOpenPayload(initialRecvWindow uint32, metadata []byte) ([]byte, error) {
	if 4+len(metadata) > MaxPayloadLen {
		return nil, ErrFrameTooLarge
	}
	buf := make([]byte, 4+len(metadata))
	binary.BigEndian.PutUint32(buf[0:4], initialRecvWindow)
	copy(buf[4:], metadata)
	return buf, nil
}

func decodeOpenPayload(payload []byte) (initialRecvWindow uint32, metadata []byte, err error) {
	if len(payload) == 0 {
		return DefaultInitialStreamWindow, nil, nil
	}
	if len(payload) < 4 {
		return 0, nil, ErrInvalidFrame
	}
	initialRecvWindow = binary.BigEndian.Uint32(payload[0:4])
	if len(payload) > 4 {
		metadata = make([]byte, len(payload)-4)
		copy(metadata, payload[4:])
	}
	return initialRecvWindow, metadata, nil
}

func encodeUint32Payload(v uint32) []byte {
	buf := make([]byte, 4)
	binary.BigEndian.PutUint32(buf, v)
	return buf
}

func decodeUint32Payload(payload []byte) (uint32, error) {
	if len(payload) != 4 {
		return 0, ErrInvalidFrame
	}
	return binary.BigEndian.Uint32(payload), nil
}

func calcCreditHint(available, initial int) uint8 {
	if initial <= 0 || available <= 0 {
		return 0
	}
	if available >= initial {
		return 100
	}
	return uint8((available * 100) / initial)
}
