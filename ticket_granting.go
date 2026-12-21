package nex

import (
	"context"
	"errors"
)

// Ticket Granting method IDs used by the Nintendo Switch profile.
const (
	TicketGrantingMethodLogin uint32 = iota + 1
	TicketGrantingMethodLoginEx
	TicketGrantingMethodRequestTicket
	TicketGrantingMethodGetPID
	TicketGrantingMethodGetName
	TicketGrantingMethodLoginWithContext
)

// TicketProvider supplies game-account and ticket policy to the service.
// Authentication token validation stays application-owned.
type TicketProvider interface {
	RequestTicket(context.Context, uint64, uint64) (ticket []byte, sourceKey string, result NEXError)
	PIDForName(context.Context, string) (uint64, bool)
	NameForPID(context.Context, uint64) (string, bool)
}

// TicketGrantingProtocol implements RequestTicket, GetPID and GetName.
// Login variants are delegated because token formats vary between backends.
type TicketGrantingProtocol struct {
	Provider     TicketProvider
	LoginHandler func(context.Context, uint32, []byte) ([]byte, uint32)
}

func (protocol *TicketGrantingProtocol) ID() uint16 { return ProtocolTicketGranting }

// RegisterEndpoint installs Switch Ticket Granting handlers on endpoint.
func (protocol *TicketGrantingProtocol) RegisterEndpoint(endpoint *Endpoint) {
	if endpoint == nil {
		return
	}
	endpoint.Handle(uint32(ProtocolTicketGranting), TicketGrantingMethodRequestTicket, protocol.requestTicket)
	endpoint.Handle(uint32(ProtocolTicketGranting), TicketGrantingMethodGetPID, protocol.getPID)
	endpoint.Handle(uint32(ProtocolTicketGranting), TicketGrantingMethodGetName, protocol.getName)
	for _, method := range []uint32{
		TicketGrantingMethodLogin,
		TicketGrantingMethodLoginEx,
		TicketGrantingMethodLoginWithContext,
	} {
		method := method
		endpoint.Handle(uint32(ProtocolTicketGranting), method, func(ctx context.Context, _ *Session, params []byte) ([]byte, uint32) {
			if protocol.LoginHandler == nil {
				return nil, uint32(ErrCoreNotImplemented)
			}
			return protocol.LoginHandler(ctx, method, params)
		})
	}
}

func (protocol *TicketGrantingProtocol) requestTicket(ctx context.Context, _ *Session, params []byte) ([]byte, uint32) {
	if protocol.Provider == nil {
		return nil, uint32(ErrCoreInitialization)
	}
	reader := NewReader(params)
	sourcePID := uint64(reader.PID())
	targetPID := uint64(reader.PID())
	if err := reader.Err(); err != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}

	ticket, sourceKey, result := protocol.Provider.RequestTicket(ctx, sourcePID, targetPID)
	writer := NewWriter()
	writer.Uint32(uint32(result))
	writer.Buffer(ticket)
	writer.String(sourceKey)
	if err := writer.Err(); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	response, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return response, 0
}

func (protocol *TicketGrantingProtocol) getPID(ctx context.Context, _ *Session, params []byte) ([]byte, uint32) {
	if protocol.Provider == nil {
		return nil, uint32(ErrCoreInitialization)
	}
	reader := NewReader(params)
	username := reader.String()
	if err := reader.Err(); err != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	pid, found := protocol.Provider.PIDForName(ctx, username)
	if !found {
		pid = 0
	}
	writer := NewWriter()
	writer.PID(PID(pid))
	response, _ := writer.Bytes()
	return response, 0
}

func (protocol *TicketGrantingProtocol) getName(ctx context.Context, _ *Session, params []byte) ([]byte, uint32) {
	if protocol.Provider == nil {
		return nil, uint32(ErrCoreInitialization)
	}
	reader := NewReader(params)
	pid := reader.PID()
	if err := reader.Err(); err != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	name, found := protocol.Provider.NameForPID(ctx, uint64(pid))
	if !found {
		name = ""
	}
	writer := NewWriter()
	writer.String(name)
	if err := writer.Err(); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	response, _ := writer.Bytes()
	return response, 0
}

// TicketGrantingClient invokes the common Switch authentication methods.
type TicketGrantingClient struct{ ProtocolClient }

func NewTicketGrantingClient(invoker RMCInvoker) *TicketGrantingClient {
	return &TicketGrantingClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolTicketGranting}}
}

// RequestTicket requests a server ticket for targetPID from sourcePID.
func (client *TicketGrantingClient) RequestTicket(ctx context.Context, sourcePID, targetPID PID) (Result, []byte, string, error) {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		writer.PID(sourcePID)
		writer.PID(targetPID)
		return writer.Err()
	})
	if err != nil {
		return 0, nil, "", err
	}
	data, err := client.Call(ctx, TicketGrantingMethodRequestTicket, parameters)
	if err != nil {
		return 0, nil, "", err
	}
	var result Result
	var ticket []byte
	var sourceKey string
	err = decodeMethodResponse(data, func(reader *Reader) error {
		result = Result(reader.Uint32())
		ticket = reader.Buffer()
		sourceKey = reader.String()
		return reader.Err()
	})
	return result, ticket, sourceKey, err
}

// GetPID resolves a principal name to its PID.
func (client *TicketGrantingClient) GetPID(ctx context.Context, name string) (PID, error) {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		writer.String(name)
		return writer.Err()
	})
	if err != nil {
		return 0, err
	}
	data, err := client.Call(ctx, TicketGrantingMethodGetPID, parameters)
	if err != nil {
		return 0, err
	}
	var pid PID
	err = decodeMethodResponse(data, func(reader *Reader) error { pid = reader.PID(); return reader.Err() })
	return pid, err
}

// GetName resolves a PID to its principal name.
func (client *TicketGrantingClient) GetName(ctx context.Context, pid PID) (string, error) {
	parameters, err := encodeMethodParameters(func(writer *Writer) error {
		writer.PID(pid)
		return writer.Err()
	})
	if err != nil {
		return "", err
	}
	data, err := client.Call(ctx, TicketGrantingMethodGetName, parameters)
	if err != nil {
		return "", err
	}
	var name string
	err = decodeMethodResponse(data, func(reader *Reader) error { name = reader.String(); return reader.Err() })
	return name, err
}

// Login forwards a Switch authentication variant with game-defined parameters.
func (client *TicketGrantingClient) Login(ctx context.Context, methodID uint32, parameters []byte) ([]byte, error) {
	switch methodID {
	case TicketGrantingMethodLogin, TicketGrantingMethodLoginEx, TicketGrantingMethodLoginWithContext:
		return client.Call(ctx, methodID, parameters)
	default:
		return nil, errors.New("nex: method is not a Ticket Granting login variant")
	}
}

// ValidateTicketRequest decodes RequestTicket's two Switch PID parameters.
func ValidateTicketRequest(data []byte) (sourcePID, targetPID PID, err error) {
	reader := NewReader(data)
	sourcePID = reader.PID()
	targetPID = reader.PID()
	if err = reader.Err(); err != nil {
		return 0, 0, err
	}
	if reader.Remaining() != 0 {
		return 0, 0, errors.New("nex: trailing RequestTicket bytes")
	}
	return sourcePID, targetPID, nil
}
