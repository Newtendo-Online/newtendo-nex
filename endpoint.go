package nex

import (
	"sort"
	"sync"
)

// Endpoint is one virtual NEX service port, commonly 1 for authentication and
// 2 for the secure game connection.
type Endpoint struct {
	StreamID       byte
	AccessKey      string
	ConnectHandler func(*Session, []byte) ([]byte, uint32)
	OnConnect      func(*Session)
	OnDisconnect   func(*Session)

	mu       sync.RWMutex
	handlers map[uint64]MethodHandler
	services map[uint16]Protocol
}

type PRUDPEndPoint = Endpoint

// NewEndpoint creates a NEX endpoint bound to one PRUDPLite stream ID.
func NewEndpoint(streamID byte) *Endpoint {
	return &Endpoint{StreamID: streamID, handlers: make(map[uint64]MethodHandler), services: make(map[uint16]Protocol)}
}

// NewPRUDPEndPoint is an alias-style constructor for a PRUDP endpoint.
func NewPRUDPEndPoint(streamID byte) *Endpoint { return NewEndpoint(streamID) }

// Handle registers a handler for one protocol and method ID pair.
func (e *Endpoint) Handle(protocolID uint16, methodID uint32, handler MethodHandler) {
	if e == nil || handler == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.handlers[methodKey(protocolID, methodID)] = handler
}

// Register installs a protocol and records it on the endpoint.
func (e *Endpoint) Register(protocol Protocol) {
	if e == nil || protocol == nil {
		return
	}
	e.mu.Lock()
	e.services[protocol.ID()] = protocol
	e.mu.Unlock()
	protocol.Register(e)
}

// RegisterProtocols installs each supplied protocol on the endpoint.
func (e *Endpoint) RegisterProtocols(protocols ...Protocol) {
	for _, protocol := range protocols {
		e.Register(protocol)
	}
}

// ProtocolIDs returns the registered protocol IDs in ascending order.
func (e *Endpoint) ProtocolIDs() []uint16 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	ids := make([]uint16, 0, len(e.services))
	for id := range e.services {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// lookup finds the handler registered for a protocol and method pair.
func (e *Endpoint) lookup(protocolID uint16, methodID uint32) MethodHandler {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.handlers[methodKey(protocolID, methodID)]
}
