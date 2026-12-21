package nex

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/gorilla/websocket"
)

// MethodHandler handles one RMC method. Return method result bytes and zero on
// success, or an NEX result code on failure. Parameters remain service-defined.
type MethodHandler func(context.Context, *Session, []byte) ([]byte, uint32)

// Server accepts PRUDPLite WebSocket connections and dispatches RMC methods.
// Deploy it behind TLS so clients use WSS.
type Server struct {
	Upgrader           websocket.Upgrader
	AccessKey          string
	MinorVersion       byte
	MaxFragmentPayload int
	MaxMessageSize     int64
	Logger             *log.Logger
	ConnectHandler     func(context.Context, *Session, []byte) ([]byte, uint32)

	mu        sync.RWMutex
	handlers  map[uint32]map[uint32]MethodHandler
	endpoints map[byte]*EndPoint
}

// NewServer constructs a Switch PRUDPLite server with conservative packet
// limits and same-origin WebSocket checks.
func NewServer() *Server {
	return &Server{
		Upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
		},
		MaxFragmentPayload: 1300,
		MaxMessageSize:     4 << 20,
		handlers:           make(map[uint32]map[uint32]MethodHandler),
		endpoints:          map[byte]*EndPoint{1: NewEndPoint(1)},
	}
}

// PRUDPServer is an alias for Server for users familiar with NEX naming.
type PRUDPServer = Server

// NewPRUDPServer constructs a Switch PRUDPLite server.
func NewPRUDPServer() *PRUDPServer { return NewServer() }

// ListenAndServe serves the WebSocket endpoint on addr over plain HTTP. Put it
// behind TLS or use http.Server.ServeTLS for production WSS.
func (s *Server) ListenAndServe(addr string) error {
	return http.ListenAndServe(addr, s)
}

// Handle registers or replaces one RMC method handler.
func (s *Server) Handle(protocol, method uint32, handler MethodHandler) {
	if s == nil || handler == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handlers == nil {
		s.handlers = make(map[uint32]map[uint32]MethodHandler)
	}
	methods := s.handlers[protocol]
	if methods == nil {
		methods = make(map[uint32]MethodHandler)
		s.handlers[protocol] = methods
	}
	methods[method] = handler
}

// Endpoint returns the endpoint bound to a PRUDPLite destination port.
func (s *Server) Endpoint(port byte) *EndPoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.endpoints[port]
}

// BindEndPoint binds an endpoint to its PRUDPLite virtual destination port.
func (s *Server) BindEndPoint(endpoint *EndPoint) {
	if endpoint == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.endpoints == nil {
		s.endpoints = make(map[byte]*EndPoint)
	}
	s.endpoints[endpoint.StreamID] = endpoint
}

// BindPRUDPEndPoint is the long form retained for nex-go-style call sites.
func (s *Server) BindPRUDPEndPoint(endpoint *EndPoint) { s.BindEndPoint(endpoint) }

// Register installs a protocol implementation on the default authentication
// endpoint (port 1).
func (s *Server) Register(protocol Protocol) {
	if s == nil || protocol == nil {
		return
	}
	endpoint := s.Endpoint(1)
	if endpoint == nil {
		endpoint = NewEndPoint(1)
		s.BindEndPoint(endpoint)
	}
	endpoint.Register(protocol)
}

// RegisterProtocols installs protocol implementations on the default
// authentication endpoint (port 1).
func (s *Server) RegisterProtocols(protocols ...Protocol) {
	if s == nil {
		return
	}
	endpoint := s.Endpoint(1)
	if endpoint == nil {
		endpoint = NewEndPoint(1)
		s.BindEndPoint(endpoint)
	}
	endpoint.RegisterProtocols(protocols...)
}

func (s *Server) lookup(protocol, method uint32) MethodHandler {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.handlers[protocol][method]
}

// ServeHTTP upgrades a WebSocket and serves the NEX session until disconnect.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, err := s.Upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	if s.MaxMessageSize > 0 {
		conn.SetReadLimit(s.MaxMessageSize)
	}

	session := &Session{server: s, ws: conn, ctx: r.Context()}
	if err := session.serve(); err != nil && s.Logger != nil {
		s.Logger.Printf("PRUDPLite session: %v", err)
	}
}

// Session represents one established (or establishing) NEX connection.
type Session struct {
	server       *Server
	endpoint     *EndPoint
	ws           *websocket.Conn
	ctx          context.Context
	writeMu      sync.Mutex
	connected    bool
	minor        byte
	PID          uint64
	ConnectionID uint32
	sourcePort   byte
	destPort     byte
	sourceType   byte
	destType     byte
	connSig      []byte
	seq          atomic.Uint32
	rmcCallID    atomic.Uint32
	reassembler  Reassembler
}

// Context returns the context attached to the HTTP request that opened the WS.
func (s *Session) Context() context.Context { return s.ctx }

// RemoteAddr returns the WebSocket peer address.
func (s *Session) RemoteAddr() string { return s.ws.RemoteAddr().String() }

func (s *Session) serve() error {
	for {
		messageType, data, err := s.ws.ReadMessage()
		if err != nil {
			return err
		}
		if messageType != websocket.BinaryMessage {
			return errors.New("nex: expected binary WebSocket frame")
		}

		packet, err := Decode(data)
		if err != nil {
			return err
		}
		s.sourcePort = packet.DestPort
		s.destPort = packet.SourcePort
		s.sourceType = packet.DestType
		s.destType = packet.SourceType

		if err := s.handlePacket(packet); err != nil {
			return err
		}
	}
}

func (s *Session) handlePacket(packet Packet) error {
	switch packet.Type {
	case TypeSYN:
		return s.handleSYN(packet)
	case TypeConnect:
		return s.handleConnect(packet)
	case TypePing:
		return s.sendPacket(Packet{
			Type:     TypePing,
			Flags:    FlagACK,
			PacketID: packet.PacketID,
		})
	case TypePiaKeepalive:
		if packet.Flags&FlagACK != 0 {
			return nil
		}
		return s.sendPacket(Packet{
			Type:     TypePiaKeepalive,
			Flags:    FlagACK,
			PacketID: packet.PacketID,
		})
	case TypeDisconnect:
		for i := 0; i < 3; i++ {
			if err := s.sendPacket(Packet{Type: TypeDisconnect, Flags: FlagACK, PacketID: packet.PacketID}); err != nil {
				return err
			}
		}
		return errors.New("nex: peer disconnected")
	case TypeData:
		return s.handleData(packet)
	default:
		return nil
	}
}

func (s *Session) handleSYN(packet Packet) error {
	s.endpoint = s.server.Endpoint(packet.DestPort)
	if s.endpoint == nil {
		return fmt.Errorf("nex: no endpoint bound to virtual port %d", packet.DestPort)
	}
	s.connSig = ConnectionSignature(s.ws.RemoteAddr().String())
	clientMinor := packet.MinorVersion
	if clientMinor > s.server.MinorVersion {
		clientMinor = s.server.MinorVersion
	}
	s.minor = clientMinor
	return s.sendPacket(Packet{
		Type:                TypeSYN,
		Flags:               FlagACK,
		PacketID:            packet.PacketID,
		MinorVersion:        clientMinor,
		ConnectionSignature: s.connSig,
	})
}

func (s *Session) handleConnect(packet Packet) error {
	if s.endpoint == nil || len(s.connSig) != md5.Size {
		return errors.New("nex: CONNECT received before SYN")
	}
	var proof []byte
	proof = packet.Signature
	accessKey := s.server.AccessKey
	if s.endpoint.AccessKey != "" {
		accessKey = s.endpoint.AccessKey
	}
	expected := LiteSignature(accessKey, s.connSig)
	if len(s.connSig) != md5.Size || !hmac.Equal(proof, expected) {
		return fmt.Errorf("nex: invalid Lite CONNECT signature")
	}

	var response []byte
	connectHandler := s.server.ConnectHandler
	if s.endpoint.ConnectHandler != nil {
		connectHandler = s.endpoint.ConnectHandler
	}
	if connectHandler != nil {
		var result uint32
		response, result = connectHandler(s.ctx, s, packet.Payload)
		if result != 0 {
			return fmt.Errorf("nex: CONNECT handler rejected peer: %s", NEXError(result))
		}
	}
	s.connected = true
	return s.sendPacket(Packet{
		Type:         TypeConnect,
		Flags:        FlagACK,
		PacketID:     packet.PacketID,
		MinorVersion: s.minor,
		Payload:      response,
	})
}

func (s *Session) handleData(packet Packet) error {
	if packet.Flags&FlagReliable != 0 && packet.Flags&FlagACK == 0 {
		if err := s.sendPacket(Packet{Type: TypeData, Flags: FlagACK, PacketID: packet.PacketID}); err != nil {
			return err
		}
	}
	if packet.Flags&FlagACK != 0 {
		return nil
	}

	assembled, complete, err := s.reassembler.Push(packet)
	if err != nil {
		return err
	}
	if complete && s.connected && len(assembled.Payload) > 0 {
		return s.handleRMC(assembled.Payload)
	}
	return nil
}

func (s *Session) sendPacket(packet Packet) error {
	packet.SourcePort = s.sourcePort
	packet.DestPort = s.destPort
	packet.SourceType = s.sourceType
	packet.DestType = s.destType
	parts, err := FragmentPacket(packet, s.server.MaxFragmentPayload)
	if err != nil {
		return err
	}

	for _, part := range parts {
		if part.Type == TypeData && part.Flags&FlagACK == 0 {
			part.PacketID = uint16(s.seq.Add(1))
		}
		if err := s.writePacket(part); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) writePacket(packet Packet) error {
	data, err := packet.Encode()
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.ws.WriteMessage(websocket.BinaryMessage, data)
}

func (s *Session) handleRMC(data []byte) error {
	request, err := ParseRMCMessage(data)
	if err != nil {
		return err
	}
	if !request.IsRequest {
		return errors.New("nex: received an RMC response where a request was expected")
	}

	var handler MethodHandler
	if s.endpoint != nil {
		handler = s.endpoint.lookup(uint32(request.ProtocolID), request.MethodID)
	}
	if handler == nil {
		handler = s.server.lookup(uint32(request.ProtocolID), request.MethodID)
	}
	response := RMCMessage{
		ProtocolID: request.ProtocolID,
		IsSuccess:  true,
		CallID:     request.CallID,
		MethodID:   request.MethodID,
	}
	if handler == nil {
		response.ErrorCode = uint32(ErrCoreNotImplemented)
		response.IsSuccess = false
	} else {
		response.Parameters, response.ErrorCode = handler(s.ctx, s, request.Parameters)
		response.IsSuccess = response.ErrorCode == 0
	}

	data, err = response.MarshalBinary()
	if err != nil {
		return err
	}
	return s.sendPacket(Packet{Type: TypeData, Flags: FlagReliable | FlagNeedACK, Payload: data})
}

// SendNotification sends an unsolicited encoded RMC notification packet.
func (s *Session) SendNotification(payload []byte) error {
	return s.sendPacket(Packet{Type: TypeData, Flags: FlagReliable | FlagNeedACK, Payload: payload})
}

// PushNotification sends a Switch NotificationEvent as an unsolicited RMC
// request from the server to this session.
func (s *Session) PushNotification(event NotificationEvent) error {
	writer := NewWriter()
	if err := EncodeStructure(writer, &event); err != nil {
		return err
	}
	parameters, err := writer.Bytes()
	if err != nil {
		return err
	}
	callID := 0xfffe0000 + s.rmcCallID.Add(1)
	message := NewRMCRequest(ProtocolNotifications, callID, NotificationMethodProcessEvent, parameters)
	data, err := message.MarshalBinary()
	if err != nil {
		return err
	}
	return s.SendNotification(data)
}

// SendPacket sends an application-owned PRUDPLite packet on this session.
func (s *Session) SendPacket(packet Packet) error { return s.sendPacket(packet) }
