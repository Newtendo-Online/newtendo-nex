package nex

import (
	"context"
	"errors"
)

// RMCInvoker is implemented by Client and can also be implemented by tests or
// an application-specific transport.
type RMCInvoker interface {
	Call(context.Context, uint16, uint32, []byte) (RMCMessage, error)
}

// RMCMessageSender is implemented by Client for no-response RMC calls.
type RMCMessageSender interface {
	SendRMC(context.Context, uint16, uint32, []byte) error
}

// ProtocolClient binds an RMC invoker to one protocol ID.
type ProtocolClient struct {
	Invoker    RMCInvoker
	ProtocolID uint16
}

// Call sends raw method parameters to this protocol and returns the raw
// response parameters. Method-specific codecs are kept in protocol files.
func (client ProtocolClient) Call(ctx context.Context, methodID uint32, parameters []byte) ([]byte, error) {
	if client.Invoker == nil {
		return nil, errors.New("nex: protocol client has no RMC invoker")
	}
	response, err := client.Invoker.Call(ctx, client.ProtocolID, methodID, parameters)
	if err != nil {
		return nil, err
	}
	if response.IsRequest {
		return nil, errors.New("nex: RMC invoker returned a request message")
	}
	if !response.IsSuccess {
		return nil, RMCError{Code: response.ErrorCode}
	}
	return append([]byte(nil), response.Parameters...), nil
}

// Notify sends a no-response method supported by the invoker.
func (client ProtocolClient) Notify(ctx context.Context, methodID uint32, parameters []byte) error {
	sender, ok := client.Invoker.(RMCMessageSender)
	if !ok {
		return errors.New("nex: RMC invoker does not support no-response calls")
	}
	return sender.SendRMC(ctx, client.ProtocolID, methodID, parameters)
}

func encodeMethodParameters(encode func(*Writer) error) ([]byte, error) {
	writer := NewWriter()
	if encode != nil {
		if err := encode(writer); err != nil {
			return nil, err
		}
	}
	return writer.Bytes()
}

func decodeMethodResponse(data []byte, decode func(*Reader) error) error {
	reader := NewReader(data)
	if decode != nil {
		if err := decode(reader); err != nil {
			return err
		}
	}
	if err := reader.Err(); err != nil {
		return err
	}
	if reader.Remaining() != 0 {
		return errors.New("nex: method response has trailing bytes")
	}
	return nil
}
