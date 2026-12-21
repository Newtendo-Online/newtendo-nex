package nex

import (
	"context"
	"sort"
	"sync"
	"sync/atomic"
)

// Endpoint represents a NEX virtual server port, typically 1 for authentication
// or 2 for the secure game connection.
type Endpoint struct {
	StreamID        byte
	AccessKey       string
	ConnectHandler  func(context.Context, *Session, []byte) ([]byte, uint32)
	OnConnect       func(*Session)
	OnDisconnect    func(*Session)
	OnRMC           func(*Session, RMCMessage)
	OnNATProperties func(pid uint64, mapping, filtering, roundTripMillis uint32)

	mu        sync.RWMutex
	handlers  map[uint32]map[uint32]MethodHandler
	protocols map[uint32]Protocol
	fallback  MethodHandler

	sessionMu sync.RWMutex
	sessions  map[uint32]*Session
	nextID    atomic.Uint32

	packetHandlers map[PacketType]SessionPacketHandler
}

// SessionPacketHandler handles one registered non-RMC PRUDPLite packet type.
type SessionPacketHandler func(*Session, Packet) error

// EndPoint is the older spelling of Endpoint.
type EndPoint = Endpoint

// NewEndpoint creates a protocol endpoint bound to one PRUDPLite virtual port.
func NewEndpoint(streamID byte) *Endpoint {
	return &Endpoint{
		StreamID:       streamID,
		handlers:       make(map[uint32]map[uint32]MethodHandler),
		protocols:      make(map[uint32]Protocol),
		sessions:       make(map[uint32]*Session),
		packetHandlers: make(map[PacketType]SessionPacketHandler),
	}
}

// NewEndPoint is kept for compatibility; prefer NewEndpoint.
func NewEndPoint(streamID byte) *Endpoint { return NewEndpoint(streamID) }

// NewSwitchV1Endpoint creates an endpoint and installs its protocols.
func NewSwitchV1Endpoint(streamID byte, accessKey string, protocols ...Protocol) *Endpoint {
	endpoint := NewEndpoint(streamID)
	endpoint.AccessKey = accessKey
	endpoint.RegisterProtocols(protocols...)
	return endpoint
}

// NewPRUDPEndPoint is the NEX-style constructor name for NewEndPoint.
func NewPRUDPEndPoint(streamID byte) *Endpoint { return NewEndpoint(streamID) }

// Handle registers an RMC method on this endpoint.
func (endpoint *Endpoint) Handle(protocol, method uint32, handler MethodHandler) {
	if endpoint == nil || handler == nil {
		return
	}
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	if endpoint.handlers == nil {
		endpoint.handlers = make(map[uint32]map[uint32]MethodHandler)
	}
	methods := endpoint.handlers[protocol]
	if methods == nil {
		methods = make(map[uint32]MethodHandler)
		endpoint.handlers[protocol] = methods
	}
	methods[method] = handler
}

// Register installs a protocol implementation on this endpoint.
func (endpoint *Endpoint) Register(protocol Protocol) {
	if endpoint == nil || protocol == nil {
		return
	}
	protocolID := uint32(protocol.ID())
	endpoint.mu.Lock()
	if endpoint.protocols == nil {
		endpoint.protocols = make(map[uint32]Protocol)
	}
	endpoint.protocols[protocolID] = protocol
	// Re-registering a protocol replaces its whole method set. This prevents
	// handlers from an older implementation from remaining reachable.
	delete(endpoint.handlers, protocolID)
	endpoint.mu.Unlock()
	protocol.RegisterEndpoint(endpoint)
}

// RegisterProtocols installs several protocol implementations on this endpoint.
// A protocol ID is its namespace; registering the same ID again replaces the
// implementation and all handlers previously installed in that namespace.
func (endpoint *Endpoint) RegisterProtocols(protocols ...Protocol) {
	for _, protocol := range protocols {
		endpoint.Register(protocol)
	}
}

// SetFallbackHandler installs a handler for methods whose protocol/method pair
// has no explicit registration. Pass nil to restore the NotImplemented reply.
func (endpoint *Endpoint) SetFallbackHandler(handler MethodHandler) {
	if endpoint == nil {
		return
	}
	endpoint.mu.Lock()
	endpoint.fallback = handler
	endpoint.mu.Unlock()
}

// Protocol returns the implementation registered for id, if any.
func (endpoint *Endpoint) Protocol(id uint16) Protocol {
	if endpoint == nil {
		return nil
	}
	endpoint.mu.RLock()
	defer endpoint.mu.RUnlock()
	return endpoint.protocols[uint32(id)]
}

// ProtocolIDs returns the registered IDs in ascending order.
func (endpoint *Endpoint) ProtocolIDs() []uint16 {
	if endpoint == nil {
		return nil
	}
	endpoint.mu.RLock()
	ids := make([]uint16, 0, len(endpoint.protocols))
	for id := range endpoint.protocols {
		if id <= 0xffff {
			ids = append(ids, uint16(id))
		}
	}
	endpoint.mu.RUnlock()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// RegisterPacketHandler installs a handler for a non-RMC packet on this port.
// It is useful for title-specific Pia extensions that require an acknowledgement.
func (endpoint *Endpoint) RegisterPacketHandler(packetType PacketType, handler SessionPacketHandler) {
	if endpoint == nil {
		return
	}
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	if endpoint.packetHandlers == nil {
		endpoint.packetHandlers = make(map[PacketType]SessionPacketHandler)
	}
	if handler == nil {
		delete(endpoint.packetHandlers, packetType)
		return
	}
	endpoint.packetHandlers[packetType] = handler
}

func (endpoint *Endpoint) packetHandler(packetType PacketType) SessionPacketHandler {
	if endpoint == nil {
		return nil
	}
	endpoint.mu.RLock()
	defer endpoint.mu.RUnlock()
	return endpoint.packetHandlers[packetType]
}

func (endpoint *Endpoint) registerSession(session *Session) {
	if endpoint == nil || session == nil {
		return
	}
	id := endpoint.nextID.Add(1)
	if id == 0 {
		id = endpoint.nextID.Add(1)
	}
	session.SessionID = id
	endpoint.sessionMu.Lock()
	endpoint.sessions[id] = session
	endpoint.sessionMu.Unlock()
	if endpoint.OnConnect != nil {
		endpoint.OnConnect(session)
	}
}

func (endpoint *Endpoint) unregisterSession(session *Session) {
	if endpoint == nil || session == nil || session.SessionID == 0 {
		return
	}
	endpoint.sessionMu.Lock()
	registered := endpoint.sessions[session.SessionID] == session
	if registered {
		delete(endpoint.sessions, session.SessionID)
	}
	endpoint.sessionMu.Unlock()
	if registered && endpoint.OnDisconnect != nil {
		endpoint.OnDisconnect(session)
	}
}

// Session returns a live session by its endpoint-local ID.
func (endpoint *Endpoint) Session(id uint32) *Session {
	if endpoint == nil {
		return nil
	}
	endpoint.sessionMu.RLock()
	defer endpoint.sessionMu.RUnlock()
	return endpoint.sessions[id]
}

// Sessions returns a snapshot of live sessions ordered by endpoint-local ID.
func (endpoint *Endpoint) Sessions() []*Session {
	if endpoint == nil {
		return nil
	}
	endpoint.sessionMu.RLock()
	sessions := make([]*Session, 0, len(endpoint.sessions))
	for _, session := range endpoint.sessions {
		sessions = append(sessions, session)
	}
	endpoint.sessionMu.RUnlock()
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].SessionID < sessions[j].SessionID })
	return sessions
}

// SessionForPID returns the newest live session for pid, if one is connected.
func (endpoint *Endpoint) SessionForPID(pid uint64) *Session {
	var newest *Session
	for _, session := range endpoint.Sessions() {
		if session.PID == pid && (newest == nil || session.SessionID > newest.SessionID) {
			newest = session
		}
	}
	return newest
}

func (endpoint *Endpoint) notifyRMC(session *Session, message RMCMessage) {
	if endpoint != nil && endpoint.OnRMC != nil {
		endpoint.OnRMC(session, message)
	}
}

func (endpoint *Endpoint) lookup(protocol, method uint32) MethodHandler {
	endpoint.mu.RLock()
	defer endpoint.mu.RUnlock()
	if handler := endpoint.handlers[protocol][method]; handler != nil {
		return handler
	}
	return endpoint.fallback
}
