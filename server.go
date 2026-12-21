package nex

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/lxzan/gws"
)

// MethodHandler handles one RMC method. Return method result bytes and zero on
// success, or an NEX result code on failure. Parameters remain service-defined.
type MethodHandler func(context.Context, *Session, []byte) ([]byte, uint32)

// Server accepts PRUDPLite WebSocket connections and dispatches RMC methods.
// Deploy it behind TLS so clients use WSS.
type Server struct {
	// Upgrader is retained for source compatibility. NEX server connections use
	// the permissive WebSocket transport configured by WebSocketAuthorize.
	Upgrader              websocket.Upgrader
	AccessKey             string
	MinorVersion          byte
	MaxFragmentPayload    int
	MaxMessageSize        int64
	FragmentPacing        time.Duration
	ReliableRetryInterval time.Duration
	MaxReliableRetries    int
	Logger                *log.Logger
	ConnectHandler        func(context.Context, *Session, []byte) ([]byte, uint32)
	CustomHTTPHandler     http.Handler
	WebSocketAuthorize    func(*http.Request) bool
	wsUpgrader            *gws.Upgrader
	wsUpgraderOnce        sync.Once
	wsSessions            sync.Map // *gws.Conn -> *Session

	mu        sync.RWMutex
	handlers  map[uint32]map[uint32]MethodHandler
	endpoints map[byte]*Endpoint
}

// NewServer constructs a Switch PRUDPLite server with conservative packet
// limits and NEX-compatible WebSocket handshake handling.
func NewServer() *Server {
	server := &Server{
		Upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
		},
		MaxFragmentPayload:    1300,
		MaxMessageSize:        4 << 20,
		FragmentPacing:        15 * time.Millisecond,
		ReliableRetryInterval: 2 * time.Second,
		MaxReliableRetries:    3,
		handlers:              make(map[uint32]map[uint32]MethodHandler),
		endpoints:             map[byte]*Endpoint{1: NewEndpoint(1)},
	}
	server.initWebSocketUpgrader()
	return server
}

func (server *Server) initWebSocketUpgrader() {
	server.wsUpgraderOnce.Do(func() {
		server.wsUpgrader = gws.NewUpgrader(server, &gws.ServerOption{
			ReadBufferSize:     64 << 10,
			ReadMaxPayloadSize: int(server.MaxMessageSize),
			Authorize: func(request *http.Request, _ gws.SessionStorage) bool {
				return server.WebSocketAuthorize == nil || server.WebSocketAuthorize(request)
			},
		})
	})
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
func (s *Server) Endpoint(port byte) *Endpoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.endpoints[port]
}

// BindEndpoint binds an endpoint to its PRUDPLite virtual destination port.
func (s *Server) BindEndpoint(endpoint *Endpoint) {
	if endpoint == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.endpoints == nil {
		s.endpoints = make(map[byte]*Endpoint)
	}
	s.endpoints[endpoint.StreamID] = endpoint
}

// AddEndpoint creates, configures, registers and binds one endpoint.
func (s *Server) AddEndpoint(streamID byte, accessKey string, protocols ...Protocol) *Endpoint {
	if s == nil {
		return nil
	}
	endpoint := NewSwitchV1Endpoint(streamID, accessKey, protocols...)
	s.BindEndpoint(endpoint)
	return endpoint
}

// BindEndPoint is kept for compatibility; prefer BindEndpoint.
func (s *Server) BindEndPoint(endpoint *Endpoint) { s.BindEndpoint(endpoint) }

// BindPRUDPEndPoint is the long form retained for nex-go-style call sites.
func (s *Server) BindPRUDPEndPoint(endpoint *Endpoint) { s.BindEndpoint(endpoint) }

// Register installs a protocol implementation on the default authentication
// endpoint (port 1).
func (s *Server) Register(protocol Protocol) {
	if s == nil || protocol == nil {
		return
	}
	endpoint := s.Endpoint(1)
	if endpoint == nil {
		endpoint = NewEndpoint(1)
		s.BindEndpoint(endpoint)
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
		endpoint = NewEndpoint(1)
		s.BindEndpoint(endpoint)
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
	s.initWebSocketUpgrader()
	if r.Header.Get("Upgrade") == "" && r.Header.Get("Sec-WebSocket-Key") == "" && s.CustomHTTPHandler != nil {
		s.CustomHTTPHandler.ServeHTTP(w, r)
		return
	}
	socket, err := s.wsUpgrader.Upgrade(w, r)
	if err != nil {
		if s.Logger != nil {
			s.Logger.Printf("WebSocket upgrade from %s failed: %v", r.RemoteAddr, err)
		}
		return
	}
	go socket.ReadLoop()
}

// OnOpen initializes a session for a successfully upgraded WebSocket.
func (s *Server) OnOpen(socket *gws.Conn) {
	session := &Session{server: s, socket: socket, remoteAddr: socket.RemoteAddr().String(), ctx: context.Background()}
	s.wsSessions.Store(socket, session)
}

// OnClose removes the session and releases its outstanding reliable packets.
func (s *Server) OnClose(socket *gws.Conn, _ error) {
	if value, ok := s.wsSessions.LoadAndDelete(socket); ok {
		value.(*Session).cleanup()
	}
}

func (s *Server) OnPing(socket *gws.Conn, _ []byte) { _ = socket.WritePong(nil) }
func (s *Server) OnPong(*gws.Conn, []byte)          {}

// OnMessage routes binary WebSocket payloads through the PRUDPLite decoder.
func (s *Server) OnMessage(socket *gws.Conn, message *gws.Message) {
	defer message.Close()
	if message.Opcode != gws.OpcodeBinary {
		return
	}
	if value, ok := s.wsSessions.Load(socket); ok {
		if err := value.(*Session).handleFrame(message.Bytes()); err != nil && s.Logger != nil {
			s.Logger.Printf("PRUDPLite session from %s: %v", socket.RemoteAddr(), err)
		}
	}
}

// Session represents one established (or establishing) NEX connection.
type Session struct {
	stationMu    sync.RWMutex
	stations     []StationURL
	server       *Server
	endpoint     *Endpoint
	ws           *websocket.Conn
	socket       *gws.Conn
	remoteAddr   string
	ctx          context.Context
	writeMu      sync.Mutex
	connected    bool
	SessionID    uint32
	minor        byte
	PID          uint64
	ConnectionID uint32
	NATMapping   uint32
	NATFiltering uint32
	NATRTTMillis uint32
	sourcePort   byte
	destPort     byte
	sourceType   byte
	destType     byte
	connSig      []byte
	seq          atomic.Uint32
	rmcCallID    atomic.Uint32
	reassembler  Reassembler
	reliableMu   sync.Mutex
	reliable     map[uint16]*pendingPacket
	receivedMu   sync.Mutex
	received     map[uint16]struct{}
	receivedIDs  []uint16
}

type pendingPacket struct {
	packet  Packet
	retries int
	timer   *time.Timer
}

// Context returns the context attached to the HTTP request that opened the WS.
func (s *Session) Context() context.Context { return s.ctx }

// RemoteAddr returns the WebSocket peer address.
func (s *Session) RemoteAddr() string {
	if s.ws != nil {
		return s.ws.RemoteAddr().String()
	}
	return s.remoteAddr
}

func (s *Session) serve() error {
	for {
		messageType, data, err := s.ws.ReadMessage()
		if err != nil {
			return err
		}
		if messageType != websocket.BinaryMessage {
			return errors.New("nex: expected binary WebSocket frame")
		}
		if err := s.handleFrame(data); err != nil {
			return err
		}
	}
}

func (s *Session) handleFrame(data []byte) error {
	packet, err := Decode(data)
	if err != nil {
		return err
	}
	s.sourcePort = packet.DestPort
	s.destPort = packet.SourcePort
	s.sourceType = packet.DestType
	s.destType = packet.SourceType
	return s.handlePacket(packet)
}

func (s *Session) handlePacket(packet Packet) error {
	if handler := s.endpoint.packetHandler(packet.Type); handler != nil {
		return handler(s, packet)
	}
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
	s.connSig = ConnectionSignature(s.RemoteAddr())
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
			return fmt.Errorf("nex: CONNECT handler rejected peer: %v", NEXError(result))
		}
	}
	if err := s.sendPacket(Packet{
		Type:         TypeConnect,
		Flags:        FlagACK | FlagHasSize,
		PacketID:     packet.PacketID,
		MinorVersion: s.minor,
		Payload:      response,
	}); err != nil {
		return err
	}
	s.connected = true
	s.endpoint.registerSession(s)
	return nil
}

func (s *Session) cleanup() {
	s.reliableMu.Lock()
	for _, pending := range s.reliable {
		pending.timer.Stop()
	}
	s.reliable = nil
	s.reliableMu.Unlock()
	if s.endpoint != nil {
		s.endpoint.unregisterSession(s)
	}
}

func (s *Session) handleData(packet Packet) error {
	if packet.Flags&FlagMultiACK != 0 {
		if len(packet.Payload) < 4 {
			return fmt.Errorf("nex: malformed multi-ack payload")
		}
		extraCount := int(packet.Payload[1])
		if len(packet.Payload) < 4+2*extraCount {
			return fmt.Errorf("nex: incomplete multi-ack sequence list")
		}
		base := binary.LittleEndian.Uint16(packet.Payload[2:4])
		extra := make(map[uint16]struct{}, extraCount)
		for i := 0; i < extraCount; i++ {
			extra[binary.LittleEndian.Uint16(packet.Payload[4+i*2:6+i*2])] = struct{}{}
		}
		s.acknowledgeThrough(base, extra)
		return nil
	}
	if packet.Flags&FlagReliable != 0 && packet.Flags&FlagACK == 0 {
		if err := s.sendPacket(Packet{Type: TypeData, Flags: FlagACK, PacketID: packet.PacketID}); err != nil {
			return err
		}
		if s.isDuplicate(packet.PacketID) {
			return nil
		}
	}
	if packet.Flags&FlagACK != 0 {
		s.acknowledge(packet.PacketID)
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
		if part.Type == TypeData && part.Flags&FlagNeedACK != 0 {
			s.trackReliable(part)
		}
		if err := s.writePacket(part); err != nil {
			if part.Type == TypeData && part.Flags&FlagNeedACK != 0 {
				s.acknowledge(part.PacketID)
			}
			return err
		}
		if len(parts) > 1 && part.FragmentID != 0 && packet.Flags&FlagNeedACK != 0 && s.server.FragmentPacing > 0 {
			time.Sleep(s.server.FragmentPacing)
		}
	}
	return nil
}

func (s *Session) acknowledgeThrough(base uint16, extra map[uint16]struct{}) {
	s.reliableMu.Lock()
	for packetID, pending := range s.reliable {
		_, listed := extra[packetID]
		if listed || int16(base-packetID) >= 0 {
			pending.timer.Stop()
			delete(s.reliable, packetID)
		}
	}
	s.reliableMu.Unlock()
}

func (s *Session) trackReliable(packet Packet) {
	s.reliableMu.Lock()
	if s.reliable == nil {
		s.reliable = make(map[uint16]*pendingPacket)
	}
	pending := &pendingPacket{packet: packet}
	s.reliable[packet.PacketID] = pending
	interval := s.server.ReliableRetryInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	pending.timer = time.AfterFunc(interval, func() { s.retryReliable(packet.PacketID, pending) })
	s.reliableMu.Unlock()
}

func (s *Session) acknowledge(packetID uint16) {
	s.reliableMu.Lock()
	if pending := s.reliable[packetID]; pending != nil {
		pending.timer.Stop()
		delete(s.reliable, packetID)
	}
	s.reliableMu.Unlock()
}

func (s *Session) retryReliable(packetID uint16, expected *pendingPacket) {
	s.reliableMu.Lock()
	pending := s.reliable[packetID]
	if pending != expected {
		s.reliableMu.Unlock()
		return
	}
	maxRetries := s.server.MaxReliableRetries
	if maxRetries <= 0 || pending.retries >= maxRetries {
		delete(s.reliable, packetID)
		s.reliableMu.Unlock()
		return
	}
	pending.retries++
	packet := pending.packet
	interval := s.server.ReliableRetryInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	pending.timer = time.AfterFunc(interval, func() { s.retryReliable(packetID, expected) })
	s.reliableMu.Unlock()
	_ = s.writePacket(packet)
}

func (s *Session) isDuplicate(packetID uint16) bool {
	s.receivedMu.Lock()
	defer s.receivedMu.Unlock()
	if s.received == nil {
		s.received = make(map[uint16]struct{})
	}
	if _, exists := s.received[packetID]; exists {
		return true
	}
	s.received[packetID] = struct{}{}
	s.receivedIDs = append(s.receivedIDs, packetID)
	if len(s.receivedIDs) > 1024 {
		oldest := s.receivedIDs[0]
		s.receivedIDs = s.receivedIDs[1:]
		delete(s.received, oldest)
	}
	return false
}

func (s *Session) writePacket(packet Packet) error {
	data, err := packet.Encode()
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.socket != nil {
		return s.socket.WriteMessage(gws.OpcodeBinary, data)
	}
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
	if s.endpoint != nil {
		s.endpoint.notifyRMC(s, request)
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
