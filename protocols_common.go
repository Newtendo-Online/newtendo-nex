package nex

import (
	"context"
	"errors"
)

// TicketProvider supplies game-account and ticket policy to the common Switch
// TicketGrantingProtocol. Authentication token validation stays application-owned.
type TicketProvider interface {
	RequestTicket(context.Context, uint64, uint64) (ticket []byte, sourceKey string, result NEXError)
	PIDForName(context.Context, string) (uint64, bool)
	NameForPID(context.Context, uint64) (string, bool)
}

// TicketGrantingProtocol implements the common Switch RequestTicket, GetPID
// and GetName methods. Login variants are delegated because token formats and
// responses vary by NEX version and game backend.
type TicketGrantingProtocol struct {
	Provider     TicketProvider
	LoginHandler func(context.Context, uint32, []byte) ([]byte, uint32)
}

// ID returns the common Ticket Granting protocol ID.
func (protocol *TicketGrantingProtocol) ID() uint16 { return ProtocolTicketGranting }

// RegisterEndpoint installs the common methods on endpoint.
func (protocol *TicketGrantingProtocol) RegisterEndpoint(endpoint *EndPoint) {
	if endpoint == nil {
		return
	}
	endpoint.Handle(uint32(ProtocolTicketGranting), MethodRequestTicket, protocol.requestTicket)
	endpoint.Handle(uint32(ProtocolTicketGranting), MethodGetPID, protocol.getPID)
	endpoint.Handle(uint32(ProtocolTicketGranting), MethodGetName, protocol.getName)
	for _, method := range []uint32{
		MethodValidateAndRequestTicket,
		MethodValidateAndRequestTicketWithCustomData,
		MethodValidateAndRequestTicketWithParam,
	} {
		method := method
		endpoint.Handle(uint32(ProtocolTicketGranting), method, func(ctx context.Context, session *Session, params []byte) ([]byte, uint32) {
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
	sourcePID := reader.Uint64()
	targetPID := reader.Uint64()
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
	writer.Uint64(pid)
	response, _ := writer.Bytes()
	return response, 0
}

func (protocol *TicketGrantingProtocol) getName(ctx context.Context, _ *Session, params []byte) ([]byte, uint32) {
	if protocol.Provider == nil {
		return nil, uint32(ErrCoreInitialization)
	}
	reader := NewReader(params)
	pid := reader.Uint64()
	if err := reader.Err(); err != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	name, found := protocol.Provider.NameForPID(ctx, pid)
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

// HealthProtocol implements NEX Health methods with an application-supplied
// status callback. Each method returns one NEX boolean and accepts no params.
type HealthProtocol struct {
	Check func(context.Context, uint32) bool
}

// ID returns the common Health protocol ID.
func (protocol *HealthProtocol) ID() uint16 { return ProtocolHealth }

// RegisterEndpoint installs PingDaemon, PingDatabase, RunSanityCheck and
// FixSanityErrors handlers on endpoint.
func (protocol *HealthProtocol) RegisterEndpoint(endpoint *EndPoint) {
	if endpoint == nil {
		return
	}
	for _, method := range []uint32{MethodPingDaemon, MethodPingDatabase, MethodRunSanityCheck, MethodFixSanityErrors} {
		method := method
		endpoint.Handle(uint32(ProtocolHealth), method, func(ctx context.Context, _ *Session, params []byte) ([]byte, uint32) {
			if len(params) != 0 {
				return nil, uint32(ErrCoreInvalidArgument)
			}
			ok := true
			if protocol.Check != nil {
				ok = protocol.Check(ctx, method)
			}
			writer := NewWriter()
			writer.Bool(ok)
			response, err := writer.Bytes()
			if err != nil {
				return nil, uint32(ErrCoreException)
			}
			return response, 0
		})
	}
}

// ValidateTicketRequest decodes the common Switch RequestTicket parameters.
func ValidateTicketRequest(data []byte) (sourcePID, targetPID uint64, err error) {
	reader := NewReader(data)
	sourcePID = reader.Uint64()
	targetPID = reader.Uint64()
	if err = reader.Err(); err != nil {
		return 0, 0, err
	}
	if reader.Remaining() != 0 {
		return 0, 0, errors.New("nex: trailing RequestTicket bytes")
	}
	return sourcePID, targetPID, nil
}
