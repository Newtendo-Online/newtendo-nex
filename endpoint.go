package nex

import (
	"context"
	"sync"
)

// EndPoint represents a NEX virtual server port, typically 1 for authentication
// or 2 for the secure game connection.
type EndPoint struct {
	StreamID       byte
	AccessKey      string
	ConnectHandler func(context.Context, *Session, []byte) ([]byte, uint32)

	mu       sync.RWMutex
	handlers map[methodKey]MethodHandler
}

// NewEndPoint creates a protocol endpoint bound to one PRUDPLite virtual port.
func NewEndPoint(streamID byte) *EndPoint {
	return &EndPoint{StreamID: streamID, handlers: make(map[methodKey]MethodHandler)}
}

// NewPRUDPEndPoint is the NEX-style constructor name for NewEndPoint.
func NewPRUDPEndPoint(streamID byte) *EndPoint { return NewEndPoint(streamID) }

// Handle registers an RMC method on this endpoint.
func (endpoint *EndPoint) Handle(protocol, method uint32, handler MethodHandler) {
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	if endpoint.handlers == nil {
		endpoint.handlers = make(map[methodKey]MethodHandler)
	}
	endpoint.handlers[methodKey{protocol: protocol, method: method}] = handler
}

// Register installs a protocol implementation on this endpoint.
func (endpoint *EndPoint) Register(protocol Protocol) {
	if protocol != nil {
		protocol.RegisterEndpoint(endpoint)
	}
}

func (endpoint *EndPoint) lookup(protocol, method uint32) MethodHandler {
	endpoint.mu.RLock()
	defer endpoint.mu.RUnlock()
	return endpoint.handlers[methodKey{protocol: protocol, method: method}]
}
