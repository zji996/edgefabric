package edgemux

import (
	"errors"
	"fmt"
)

// ErrorCode identifies the reason a stream was reset via FrameReset.
type ErrorCode uint32

const (
	ErrCodeNoError       ErrorCode = 0
	ErrCodeProtocol      ErrorCode = 1
	ErrCodeInternal      ErrorCode = 2
	ErrCodeFlowControl   ErrorCode = 3
	ErrCodeCancel        ErrorCode = 4
	ErrCodeRouteNotFound ErrorCode = 5
	ErrCodeRefusedStream ErrorCode = 6
)

func (c ErrorCode) String() string {
	switch c {
	case ErrCodeNoError:
		return "NO_ERROR"
	case ErrCodeProtocol:
		return "PROTOCOL_ERROR"
	case ErrCodeInternal:
		return "INTERNAL_ERROR"
	case ErrCodeFlowControl:
		return "FLOW_CONTROL_ERROR"
	case ErrCodeCancel:
		return "CANCEL"
	case ErrCodeRouteNotFound:
		return "ROUTE_NOT_FOUND"
	case ErrCodeRefusedStream:
		return "REFUSED_STREAM"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", uint32(c))
	}
}

// StreamResetError is returned by Stream operations after the stream has been reset.
type StreamResetError struct {
	Code ErrorCode
}

func (e *StreamResetError) Error() string {
	return fmt.Sprintf("edgemux: stream reset (%s)", e.Code)
}

func (e *StreamResetError) Is(target error) bool {
	if target == ErrStreamReset {
		return true
	}
	if other, ok := target.(*StreamResetError); ok {
		return e.Code == other.Code
	}
	return false
}

var (
	ErrInvalidHeader     = errors.New("edgemux: invalid frame header")
	ErrFrameTooLarge     = errors.New("edgemux: frame payload exceeds 32 KiB limit")
	ErrInvalidFrame      = errors.New("edgemux: invalid frame payload")
	ErrProtocol          = errors.New("edgemux: protocol error")
	ErrSessionClosed     = errors.New("edgemux: session closed")
	ErrSessionDraining   = errors.New("edgemux: session draining")
	ErrStreamClosed      = errors.New("edgemux: stream closed")
	ErrStreamWriteClosed = errors.New("edgemux: stream write side closed")
	ErrStreamReset       = errors.New("edgemux: stream reset")
	ErrStreamNotFound    = errors.New("edgemux: stream not found")
	ErrHandshakeTimeout  = errors.New("edgemux: handshake timeout")
	ErrAcceptBacklogFull = errors.New("edgemux: accept backlog full")
	ErrQueueOverflow     = errors.New("edgemux: queue overflow")
	ErrPingTimeout       = errors.New("edgemux: ping timeout")
)
