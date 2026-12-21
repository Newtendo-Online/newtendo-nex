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

func NewProtocolClient(invoker RMCInvoker, protocolID uint16) ProtocolClient {
	return ProtocolClient{Invoker: invoker, ProtocolID: protocolID}
}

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

func (c ProtocolClient) CallTyped(ctx context.Context, methodID uint32, encode func(*Writer) error, decode func(*Reader) error) error {
	writer := NewWriter()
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
	reader := NewReader(response)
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
