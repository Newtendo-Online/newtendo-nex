package nex

import (
	"context"
	"sort"
	"sync"
)

// EndPoint represents a NEX virtual server port, typically 1 for authentication
// or 2 for the secure game connection.
type EndPoint struct {
	StreamID       byte
	AccessKey      string
	ConnectHandler func(context.Context, *Session, []byte) ([]byte, uint32)

	mu        sync.RWMutex
	handlers  map[uint32]map[uint32]MethodHandler
	protocols map[uint32]Protocol
}

// NewEndPoint creates a protocol endpoint bound to one PRUDPLite virtual port.
func NewEndPoint(streamID byte) *EndPoint {
	return &EndPoint{
		StreamID:  streamID,
		handlers:  make(map[uint32]map[uint32]MethodHandler),
		protocols: make(map[uint32]Protocol),
	}
}

// NewPRUDPEndPoint is the NEX-style constructor name for NewEndPoint.
func NewPRUDPEndPoint(streamID byte) *EndPoint { return NewEndPoint(streamID) }

// Handle registers an RMC method on this endpoint.
func (endpoint *EndPoint) Handle(protocol, method uint32, handler MethodHandler) {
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
func (endpoint *EndPoint) Register(protocol Protocol) {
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
func (endpoint *EndPoint) RegisterProtocols(protocols ...Protocol) {
	for _, protocol := range protocols {
		endpoint.Register(protocol)
	}
}

// Protocol returns the implementation registered for id, if any.
func (endpoint *EndPoint) Protocol(id uint16) Protocol {
	if endpoint == nil {
		return nil
	}
	endpoint.mu.RLock()
	defer endpoint.mu.RUnlock()
	return endpoint.protocols[uint32(id)]
}

// ProtocolIDs returns the registered IDs in ascending order.
func (endpoint *EndPoint) ProtocolIDs() []uint16 {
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

func (endpoint *EndPoint) lookup(protocol, method uint32) MethodHandler {
	endpoint.mu.RLock()
	defer endpoint.mu.RUnlock()
	return endpoint.handlers[protocol][method]
}
