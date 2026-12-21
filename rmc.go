package nex

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// RMCError represents an unsuccessful RMC response.
type RMCError struct{ Code uint32 }

func (failure RMCError) Error() string {
	return fmt.Sprintf("nex: RMC error 0x%08x", failure.Code)
}

// RMCMessage is either a packed RMC request or response. IsRequest selects
// the wire form. A successful response carries Parameters; an error response
// carries ErrorCode and CallID.
type RMCMessage struct {
	IsRequest  bool
	IsSuccess  bool
	ProtocolID uint16
	CallID     uint32
	MethodID   uint32
	ErrorCode  uint32
	Parameters []byte
}

// NewRMCRequest constructs a packed RMC method request.
func NewRMCRequest(protocolID uint16, callID, methodID uint32, parameters []byte) RMCMessage {
	return RMCMessage{
		IsRequest:  true,
		ProtocolID: protocolID,
		CallID:     callID,
		MethodID:   methodID,
		Parameters: append([]byte(nil), parameters...),
	}
}

// NewRMCSuccess constructs a successful packed RMC response.
func NewRMCSuccess(protocolID uint16, callID, methodID uint32, parameters []byte) RMCMessage {
	return RMCMessage{
		IsSuccess:  true,
		ProtocolID: protocolID,
		CallID:     callID,
		MethodID:   methodID,
		Parameters: append([]byte(nil), parameters...),
	}
}

// NewRMCError constructs a failed packed RMC response.
func NewRMCError(protocolID uint16, callID, errorCode uint32) RMCMessage {
	return RMCMessage{ProtocolID: protocolID, CallID: callID, ErrorCode: errorCode}
}

// Copy returns an independent copy of the message and its parameter bytes.
func (message RMCMessage) Copy() RMCMessage {
	message.Parameters = append([]byte(nil), message.Parameters...)
	return message
}

// MarshalBinary encodes a packed request or response using the NEX RMC format.
func (message RMCMessage) MarshalBinary() ([]byte, error) {
	if !message.IsRequest && !message.IsSuccess && len(message.Parameters) != 0 {
		return nil, errors.New("nex: failed RMC response cannot contain parameters")
	}
	if !message.IsRequest && message.IsSuccess && message.MethodID > 0x7fff {
		return nil, errors.New("nex: successful RMC method ID exceeds 15 bits")
	}

	protocolHeaderSize := 1
	if message.ProtocolID >= 0x7f {
		protocolHeaderSize = 3
	}
	bodySize := protocolHeaderSize
	if message.IsRequest {
		bodySize += 8 + len(message.Parameters)
	} else if message.IsSuccess {
		bodySize += 1 + 8 + len(message.Parameters)
	} else {
		bodySize += 1 + 8
	}

	data := make([]byte, 4+bodySize)
	binary.LittleEndian.PutUint32(data[:4], uint32(bodySize))
	if message.ProtocolID < 0x7f {
		data[4] = byte(message.ProtocolID)
		if message.IsRequest {
			data[4] |= 0x80
		}
	} else {
		if message.IsRequest {
			data[4] = 0xff
		} else {
			data[4] = 0x7f
		}
		binary.LittleEndian.PutUint16(data[5:7], message.ProtocolID)
	}

	offset := 4 + protocolHeaderSize
	if message.IsRequest {
		binary.LittleEndian.PutUint32(data[offset:], message.CallID)
		binary.LittleEndian.PutUint32(data[offset+4:], message.MethodID)
		copy(data[offset+8:], message.Parameters)
		return data, nil
	}

	if message.IsSuccess {
		data[offset] = 1
		binary.LittleEndian.PutUint32(data[offset+1:], message.CallID)
		binary.LittleEndian.PutUint32(data[offset+5:], message.MethodID|0x8000)
		copy(data[offset+9:], message.Parameters)
		return data, nil
	}

	data[offset] = 0
	binary.LittleEndian.PutUint32(data[offset+1:], message.ErrorCode)
	binary.LittleEndian.PutUint32(data[offset+5:], message.CallID)
	return data, nil
}

// FromBytes decodes one complete packed RMC message into message.
func (message *RMCMessage) FromBytes(data []byte) error {
	decoded, err := ParseRMCMessage(data)
	if err != nil {
		return err
	}
	*message = decoded
	return nil
}

// ParseRMCMessage decodes one complete packed request or response.
func ParseRMCMessage(data []byte) (RMCMessage, error) {
	var message RMCMessage
	if len(data) < 6 || uint64(binary.LittleEndian.Uint32(data[:4]))+4 != uint64(len(data)) {
		return message, errors.New("nex: invalid RMC message size")
	}

	protocolByte := data[4]
	message.IsRequest = protocolByte&0x80 != 0
	message.ProtocolID = uint16(protocolByte & 0x7f)
	offset := 5
	if message.ProtocolID == 0x7f {
		if len(data) < 7 {
			return RMCMessage{}, errors.New("nex: short extended RMC protocol ID")
		}
		message.ProtocolID = binary.LittleEndian.Uint16(data[5:7])
		offset = 7
	}

	if message.IsRequest {
		if len(data) < offset+8 {
			return RMCMessage{}, errors.New("nex: short RMC request")
		}
		message.CallID = binary.LittleEndian.Uint32(data[offset:])
		message.MethodID = binary.LittleEndian.Uint32(data[offset+4:])
		message.Parameters = append([]byte(nil), data[offset+8:]...)
		return message, nil
	}

	if offset >= len(data) {
		return RMCMessage{}, errors.New("nex: short RMC response")
	}
	status := data[offset]
	offset++
	switch status {
	case 0:
		if len(data) != offset+8 {
			return RMCMessage{}, errors.New("nex: invalid RMC error response size")
		}
		message.ErrorCode = binary.LittleEndian.Uint32(data[offset:])
		message.CallID = binary.LittleEndian.Uint32(data[offset+4:])
		return message, nil
	case 1:
		if len(data) < offset+8 {
			return RMCMessage{}, errors.New("nex: short RMC success response")
		}
		message.IsSuccess = true
		message.CallID = binary.LittleEndian.Uint32(data[offset:])
		encodedMethod := binary.LittleEndian.Uint32(data[offset+4:])
		if encodedMethod&0x8000 == 0 {
			return RMCMessage{}, fmt.Errorf("nex: RMC response method marker is missing")
		}
		message.MethodID = encodedMethod &^ 0x8000
		message.Parameters = append([]byte(nil), data[offset+8:]...)
		return message, nil
	default:
		return RMCMessage{}, fmt.Errorf("nex: invalid RMC response status %d", status)
	}
}
