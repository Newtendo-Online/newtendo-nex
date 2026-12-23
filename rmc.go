package nex

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	RMCModeRequest = iota
	RMCModeResponse
)

// RMCMessage stores one NEX remote-method request, successful response, or
// error response. Result is -1 for requests and successful responses.
type RMCMessage struct {
	Settings Settings
	Mode     int
	Protocol uint16
	Method   uint32
	CallID   uint32
	Result   int64
	Body     []byte
}

// NewRMCMessage returns an empty request using the supplied NEX settings.
func NewRMCMessage(settings Settings) (RMCMessage, error) {
	if err := settings.Validate(); err != nil {
		return RMCMessage{}, err
	}
	return RMCMessage{Settings: settings, Mode: RMCModeRequest, Result: -1}, nil
}

// PrepareRMCMessage creates a message with all common header fields set.
func PrepareRMCMessage(settings Settings, mode int, protocol uint16, method, callID uint32, body []byte) (RMCMessage, error) {
	message, err := NewRMCMessage(settings)
	if err != nil {
		return RMCMessage{}, err
	}
	if mode != RMCModeRequest && mode != RMCModeResponse {
		return RMCMessage{}, fmt.Errorf("nex: invalid RMC mode %d", mode)
	}
	message.Mode = mode
	message.Protocol = protocol
	message.Method = method
	message.CallID = callID
	message.Body = append([]byte(nil), body...)
	return message, nil
}

// NewRMCRequest builds an RMC request with the supplied settings and body.
func NewRMCRequest(settings Settings, protocol uint16, method, callID uint32, body []byte) (RMCMessage, error) {
	return PrepareRMCMessage(settings, RMCModeRequest, protocol, method, callID, body)
}

// NewRMCResponse builds a successful RMC response with the supplied body.
func NewRMCResponse(settings Settings, protocol uint16, method, callID uint32, body []byte) (RMCMessage, error) {
	return PrepareRMCMessage(settings, RMCModeResponse, protocol, method, callID, body)
}

// NewRMCError builds an RMC error response carrying the given NEX result code.
func NewRMCError(settings Settings, protocol uint16, method, callID uint32, code uint32) (RMCMessage, error) {
	message, err := PrepareRMCMessage(settings, RMCModeResponse, protocol, method, callID, nil)
	if err != nil {
		return RMCMessage{}, err
	}
	message.Result = int64(code)
	return message, nil
}

// Encode serializes the message using the NEX RMC wire format.
func (message RMCMessage) Encode() ([]byte, error) {
	if err := message.Settings.Validate(); err != nil {
		return nil, err
	}
	if message.Mode != RMCModeRequest && message.Mode != RMCModeResponse {
		return nil, fmt.Errorf("nex: invalid RMC mode %d", message.Mode)
	}
	if message.Mode == RMCModeResponse && message.Result != -1 && uint64(message.Result)&0x80000000 == 0 {
		return nil, errors.New("nex: RMC error result must have its high bit set")
	}
	if message.Mode == RMCModeResponse && message.Result == -1 && message.Method > 0x7fff {
		return nil, errors.New("nex: response method ID exceeds RMC range")
	}

	protocolSize := 1
	if message.Protocol >= 0x7f {
		protocolSize = 3
	}
	bodySize := protocolSize + 1 + 8
	if message.Mode == RMCModeRequest {
		bodySize--
		bodySize += len(message.Body)
	} else if message.Result == -1 {
		bodySize += len(message.Body)
	}

	data := make([]byte, 4+bodySize)
	binary.LittleEndian.PutUint32(data[:4], uint32(bodySize))
	offset := 4
	protocolByte := byte(message.Protocol)
	if message.Protocol >= 0x7f {
		protocolByte = 0x7f
	}
	if message.Mode == RMCModeRequest {
		protocolByte |= 0x80
	}
	data[offset] = protocolByte
	offset++
	if message.Protocol >= 0x7f {
		binary.LittleEndian.PutUint16(data[offset:offset+2], message.Protocol)
		offset += 2
	}

	if message.Mode == RMCModeRequest {
		binary.LittleEndian.PutUint32(data[offset:offset+4], message.CallID)
		binary.LittleEndian.PutUint32(data[offset+4:offset+8], message.Method)
		copy(data[offset+8:], message.Body)
		return data, nil
	}

	if message.Result != -1 {
		data[offset] = 0
		binary.LittleEndian.PutUint32(data[offset+1:offset+5], uint32(message.Result))
		binary.LittleEndian.PutUint32(data[offset+5:offset+9], message.CallID)
		return data, nil
	}

	data[offset] = 1
	binary.LittleEndian.PutUint32(data[offset+1:offset+5], message.CallID)
	binary.LittleEndian.PutUint32(data[offset+5:offset+9], message.Method|0x8000)
	copy(data[offset+9:], message.Body)
	return data, nil
}

// MarshalBinary implements encoding.BinaryMarshaler using the message settings.
func (message RMCMessage) MarshalBinary() ([]byte, error) {
	return message.Encode()
}

// Decode parses data into the receiver, replacing its previous contents.
func (message *RMCMessage) Decode(data []byte) error {
	settings := message.Settings
	parsed, err := ParseRMCMessage(settings, data)
	if err != nil {
		return err
	}
	*message = parsed
	return nil
}

// ParseRMCMessage parses one complete RMC message with the provided settings.
func ParseRMCMessage(settings Settings, data []byte) (RMCMessage, error) {
	message, err := NewRMCMessage(settings)
	if err != nil {
		return RMCMessage{}, err
	}
	if len(data) < 6 || uint64(binary.LittleEndian.Uint32(data[:4]))+4 != uint64(len(data)) {
		return RMCMessage{}, errors.New("nex: invalid RMC message length")
	}

	protocolByte := data[4]
	message.Mode = RMCModeResponse
	if protocolByte&0x80 != 0 {
		message.Mode = RMCModeRequest
	}
	message.Protocol = uint16(protocolByte & 0x7f)
	offset := 5
	if message.Protocol == 0x7f {
		if len(data) < 7 {
			return RMCMessage{}, errors.New("nex: incomplete extended protocol ID")
		}
		message.Protocol = binary.LittleEndian.Uint16(data[offset : offset+2])
		offset += 2
	}

	if message.Mode == RMCModeRequest {
		if len(data) < offset+8 {
			return RMCMessage{}, errors.New("nex: incomplete RMC request")
		}
		message.CallID = binary.LittleEndian.Uint32(data[offset : offset+4])
		message.Method = binary.LittleEndian.Uint32(data[offset+4 : offset+8])
		message.Body = append([]byte(nil), data[offset+8:]...)
		return message, nil
	}

	if offset >= len(data) {
		return RMCMessage{}, errors.New("nex: incomplete RMC response")
	}
	status := data[offset]
	offset++
	switch status {
	case 0:
		if len(data) != offset+8 {
			return RMCMessage{}, errors.New("nex: invalid RMC error response")
		}
		message.Result = int64(binary.LittleEndian.Uint32(data[offset : offset+4]))
		message.CallID = binary.LittleEndian.Uint32(data[offset+4 : offset+8])
	case 1:
		if len(data) < offset+8 {
			return RMCMessage{}, errors.New("nex: incomplete RMC success response")
		}
		message.CallID = binary.LittleEndian.Uint32(data[offset : offset+4])
		method := binary.LittleEndian.Uint32(data[offset+4 : offset+8])
		if method&0x8000 == 0 {
			return RMCMessage{}, errors.New("nex: missing RMC response method marker")
		}
		message.Method = method &^ 0x8000
		message.Body = append([]byte(nil), data[offset+8:]...)
	default:
		return RMCMessage{}, fmt.Errorf("nex: invalid RMC response status %d", status)
	}
	return message, nil
}
