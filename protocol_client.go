package nex

import (
	"context"
	"errors"
)

type RMCInvoker interface {
	Call(context.Context, uint16, uint32, []byte) (RMCMessage, error)
}

type ProtocolClient struct {
	Invoker    RMCInvoker
	ProtocolID uint16
}

// NewProtocolClient binds an RMC invoker to one protocol ID.
func NewProtocolClient(invoker RMCInvoker, protocolID uint16) ProtocolClient {
	return ProtocolClient{Invoker: invoker, ProtocolID: protocolID}
}

// Call invokes a method and returns its response body.
func (c ProtocolClient) Call(ctx context.Context, methodID uint32, parameters []byte) ([]byte, error) {
	if c.Invoker == nil {
		return nil, errors.New("nex: protocol client has no transport")
	}
	message, err := c.Invoker.Call(ctx, c.ProtocolID, methodID, parameters)
	if err != nil {
		return nil, err
	}
	if message.Mode != RMCModeResponse {
		return nil, errors.New("nex: RMC call returned a request message")
	}
	if message.Result != -1 {
		return nil, NEXError(uint32(message.Result))
	}
	return append([]byte(nil), message.Body...), nil
}

// CallTyped encodes method parameters and decodes the response with NEX streams.
func (c ProtocolClient) CallTyped(ctx context.Context, methodID uint32, encode func(*StreamOut) error, decode func(*StreamIn) error) error {
	return c.CallTypedWithSettings(ctx, DefaultSettings(), methodID, encode, decode)
}

// CallTypedWithSettings encodes and decodes a method using the supplied NEX profile.
func (c ProtocolClient) CallTypedWithSettings(ctx context.Context, settings Settings, methodID uint32, encode func(*StreamOut) error, decode func(*StreamIn) error) error {
	writer, err := NewStreamOutWithSettings(settings)
	if err != nil {
		return err
	}
	if encode != nil {
		if err := encode(writer); err != nil {
			return err
		}
	}
	parameters, err := writer.Bytes()
	if err != nil {
		return err
	}
	response, err := c.Call(ctx, methodID, parameters)
	if err != nil {
		return err
	}
	reader, err := NewStreamInWithSettings(response, settings)
	if err != nil {
		return err
	}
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
