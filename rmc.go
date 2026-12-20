package nex

import (
	"encoding/binary"
	"fmt"
)

// RMCRequest is the common RMC request envelope. Parameters are opaque because
// their schema belongs to each NEX service/game protocol.
type RMCRequest struct {
	ProtocolID uint16
	CallID     uint32
	MethodID   uint32
	Parameters []byte
}

// RMCResponse contains either opaque success data or an NEX error code.
type RMCResponse struct {
	ProtocolID uint16
	Success    bool
	ErrorCode  uint32
	CallID     uint32
	MethodID   uint32
	Data       []byte
}

// RMCError represents the failure form of an RMC response.
type RMCError struct{ Code uint32 }

func (e RMCError) Error() string { return fmt.Sprintf("nex: RMC error 0x%08x", e.Code) }

func (m RMCRequest) MarshalBinary() ([]byte, error) {
	h := 1
	if m.ProtocolID > 0x7e {
		h = 3
	}
	b := make([]byte, 4+h+8+len(m.Parameters))
	binary.LittleEndian.PutUint32(b, uint32(len(b)-4))
	if h == 1 {
		b[4] = byte(m.ProtocolID) | 0x80
	} else {
		b[4] = 0xff
		binary.LittleEndian.PutUint16(b[5:7], m.ProtocolID)
	}
	off := 4 + h
	binary.LittleEndian.PutUint32(b[off:], m.CallID)
	binary.LittleEndian.PutUint32(b[off+4:], m.MethodID)
	copy(b[off+8:], m.Parameters)
	return b, nil
}

// ParseRMCRequest decodes a request envelope and leaves method parameters opaque.
func ParseRMCRequest(b []byte) (RMCRequest, error) {
	var m RMCRequest
	if len(b) < 13 || int(binary.LittleEndian.Uint32(b))+4 != len(b) {
		return m, fmt.Errorf("nex: invalid RMC request size")
	}
	id, off := b[4], 5
	if id == 0xff {
		if len(b) < 15 {
			return m, fmt.Errorf("nex: short extended RMC request")
		}
		m.ProtocolID = binary.LittleEndian.Uint16(b[5:7])
		off = 7
	} else {
		if id&0x80 == 0 {
			return m, fmt.Errorf("nex: RMC request bit is not set")
		}
		m.ProtocolID = uint16(id & 0x7f)
	}
	if len(b) < off+8 {
		return m, fmt.Errorf("nex: short RMC request")
	}
	m.CallID = binary.LittleEndian.Uint32(b[off:])
	m.MethodID = binary.LittleEndian.Uint32(b[off+4:])
	m.Parameters = append([]byte(nil), b[off+8:]...)
	return m, nil
}

// MarshalBinary encodes a success or error RMC response.
func (m RMCResponse) MarshalBinary() ([]byte, error) {
	h := 1
	if m.ProtocolID >= 0x7f {
		h = 3
	}
	n := 4 + h + 1 + 8
	if m.Success {
		n += len(m.Data)
	}
	b := make([]byte, n)
	binary.LittleEndian.PutUint32(b, uint32(n-4))
	if h == 1 {
		b[4] = byte(m.ProtocolID)
	} else {
		b[4] = 0x7f
		binary.LittleEndian.PutUint16(b[5:7], m.ProtocolID)
	}
	off := 4 + h
	if m.Success {
		b[off] = 1
		binary.LittleEndian.PutUint32(b[off+1:], m.CallID)
		binary.LittleEndian.PutUint32(b[off+5:], m.MethodID|0x8000)
		copy(b[off+9:], m.Data)
	} else {
		binary.LittleEndian.PutUint32(b[off+1:], m.ErrorCode)
		binary.LittleEndian.PutUint32(b[off+5:], m.CallID)
	}
	return b, nil
}

func ParseRMCResponse(b []byte) (RMCResponse, error) {
	var m RMCResponse
	if len(b) < 6 || int(binary.LittleEndian.Uint32(b))+4 != len(b) {
		return m, fmt.Errorf("nex: invalid RMC response size")
	}
	id := b[4]
	off := 5
	if id == 0x7f {
		if len(b) < 7 {
			return m, fmt.Errorf("nex: short extended RMC id")
		}
		m.ProtocolID = binary.LittleEndian.Uint16(b[5:7])
		off = 7
	} else {
		m.ProtocolID = uint16(id & 0x7f)
	}
	if off >= len(b) {
		return m, fmt.Errorf("nex: short RMC response")
	}
	if b[off] > 1 {
		return m, fmt.Errorf("nex: invalid RMC response status %d", b[off])
	}
	m.Success = b[off] != 0
	off++
	if m.Success {
		if len(b) < off+8 {
			return m, fmt.Errorf("nex: short RMC success response")
		}
		m.CallID = binary.LittleEndian.Uint32(b[off:])
		encodedMethod := binary.LittleEndian.Uint32(b[off+4:])
		if encodedMethod&0x8000 == 0 {
			return m, fmt.Errorf("nex: response method marker is missing")
		}
		m.MethodID = encodedMethod &^ 0x8000
		m.Data = append([]byte(nil), b[off+8:]...)
	} else {
		if len(b) < off+8 {
			return m, fmt.Errorf("nex: short RMC error response")
		}
		m.ErrorCode = binary.LittleEndian.Uint32(b[off:])
		m.CallID = binary.LittleEndian.Uint32(b[off+4:])
	}
	return m, nil
}
