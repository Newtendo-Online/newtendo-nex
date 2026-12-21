package nex

import "context"

const (
	TicketGrantingLogin            uint32 = 0x01
	TicketGrantingLoginEx          uint32 = 0x02
	TicketGrantingRequestTicket    uint32 = 0x03
	TicketGrantingGetPID           uint32 = 0x04
	TicketGrantingGetName          uint32 = 0x05
	TicketGrantingLoginWithContext uint32 = 0x06
)

type TicketProvider interface {
	RequestTicket(context.Context, PID, PID) ([]byte, string, NEXError)
	PIDForName(context.Context, string) (PID, bool)
	NameForPID(context.Context, PID) (string, bool)
}

type TicketGrantingProtocol struct {
	Provider     TicketProvider
	LoginHandler func(*Session, uint32, []byte) ([]byte, uint32)
}

func (*TicketGrantingProtocol) ID() uint16 { return ProtocolTicketGranting }

func (p *TicketGrantingProtocol) Register(endpoint *Endpoint) {
	endpoint.Handle(ProtocolTicketGranting, TicketGrantingRequestTicket, p.requestTicket)
	endpoint.Handle(ProtocolTicketGranting, TicketGrantingGetPID, p.getPID)
	endpoint.Handle(ProtocolTicketGranting, TicketGrantingGetName, p.getName)
	for _, methodID := range []uint32{TicketGrantingLogin, TicketGrantingLoginEx, TicketGrantingLoginWithContext} {
		id := methodID
		endpoint.Handle(ProtocolTicketGranting, id, func(session *Session, params []byte) ([]byte, uint32) {
			if p.LoginHandler == nil {
				return nil, uint32(ErrCoreNotImplemented)
			}
			return p.LoginHandler(session, id, params)
		})
	}
}

func (p *TicketGrantingProtocol) requestTicket(_ *Session, params []byte) ([]byte, uint32) {
	if p.Provider == nil {
		return nil, uint32(ErrCoreInitialization)
	}
	reader := NewReader(params)
	source, target := reader.PID(), reader.PID()
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	ticket, sourceKey, result := p.Provider.RequestTicket(context.Background(), source, target)
	writer := NewWriter()
	writer.Result(Result(result))
	writer.Buffer(ticket)
	writer.String(sourceKey)
	response, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return response, 0
}

func (p *TicketGrantingProtocol) getPID(_ *Session, params []byte) ([]byte, uint32) {
	if p.Provider == nil {
		return nil, uint32(ErrCoreInitialization)
	}
	reader := NewReader(params)
	name := reader.String()
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	pid, ok := p.Provider.PIDForName(context.Background(), name)
	if !ok {
		return nil, uint32(ErrRVInvalidUsername)
	}
	writer := NewWriter()
	writer.PID(pid)
	response, _ := writer.Bytes()
	return response, 0
}

func (p *TicketGrantingProtocol) getName(_ *Session, params []byte) ([]byte, uint32) {
	if p.Provider == nil {
		return nil, uint32(ErrCoreInitialization)
	}
	reader := NewReader(params)
	pid := reader.PID()
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	name, ok := p.Provider.NameForPID(context.Background(), pid)
	if !ok {
		return nil, uint32(ErrRVInvalidUsername)
	}
	writer := NewWriter()
	writer.String(name)
	response, _ := writer.Bytes()
	return response, 0
}

type TicketGrantingClient struct{ ProtocolClient }

func NewTicketGrantingClient(invoker RMCInvoker) *TicketGrantingClient {
	return &TicketGrantingClient{ProtocolClient: NewProtocolClient(invoker, ProtocolTicketGranting)}
}

func (c *TicketGrantingClient) GetPID(ctx context.Context, name string) (PID, error) {
	var pid PID
	err := c.CallTyped(ctx, TicketGrantingGetPID, func(w *Writer) error { w.String(name); return w.Err() }, func(r *Reader) error { pid = r.PID(); return r.Err() })
	return pid, err
}

func (c *TicketGrantingClient) GetName(ctx context.Context, pid PID) (string, error) {
	var name string
	err := c.CallTyped(ctx, TicketGrantingGetName, func(w *Writer) error { w.PID(pid); return w.Err() }, func(r *Reader) error { name = r.String(); return r.Err() })
	return name, err
}

func (c *TicketGrantingClient) RequestTicket(ctx context.Context, source, target PID) ([]byte, string, error) {
	var ticket []byte
	var sourceKey string
	err := c.CallTyped(ctx, TicketGrantingRequestTicket, func(w *Writer) error { w.PID(source); w.PID(target); return w.Err() }, func(r *Reader) error {
		result := r.Result()
		if result.IsError() {
			return NEXError(result)
		}
		ticket = r.Buffer()
		sourceKey = r.String()
		return r.Err()
	})
	return ticket, sourceKey, err
}
