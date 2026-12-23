package nex

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/gorilla/websocket"
)

type ServerConfig struct {
	Settings         Settings
	AccessKey        string
	MinorVersion     byte
	MaxPacketPayload int
	CheckOrigin      func(*http.Request) bool
}

// PRUDPServer serves Switch PRUDPLite sessions over WebSocket.
type PRUDPServer struct {
	Settings         Settings
	AccessKey        string
	MinorVersion     byte
	MaxPacketPayload int
	Logger           *log.Logger
	CheckOrigin      func(*http.Request) bool

	mu        sync.RWMutex
	endpoints map[byte]*Endpoint
	nextID    atomic.Uint32
	upgrader  websocket.Upgrader
}

type Server = PRUDPServer

// NewPRUDPServer creates a server with the default Switch PRUDPLite settings.
func NewPRUDPServer() *PRUDPServer {
	return NewServer(ServerConfig{Settings: DefaultSettings(), MinorVersion: 3})
}

// NewServer creates a PRUDPLite WebSocket server from an optional configuration.
func NewServer(config ...ServerConfig) *PRUDPServer {
	cfg := ServerConfig{Settings: DefaultSettings(), MinorVersion: 3}
	if len(config) != 0 {
		cfg = config[0]
		if cfg.Settings.PIDSize == 0 {
			cfg.Settings = DefaultSettings()
		}
		if cfg.MinorVersion == 0 {
			cfg.MinorVersion = 3
		}
	}
	if cfg.Settings.AccessKey == "" {
		cfg.Settings.AccessKey = cfg.AccessKey
	} else {
		cfg.AccessKey = cfg.Settings.AccessKey
	}
	if cfg.MaxPacketPayload <= 0 {
		cfg.MaxPacketPayload = cfg.Settings.FragmentSize
	}
	server := &PRUDPServer{
		Settings:  cfg.Settings,
		AccessKey: cfg.AccessKey, MinorVersion: cfg.MinorVersion,
		MaxPacketPayload: cfg.MaxPacketPayload, CheckOrigin: cfg.CheckOrigin,
		endpoints: make(map[byte]*Endpoint),
	}
	server.upgrader = websocket.Upgrader{
		Subprotocols: []string{"NEX"},
		CheckOrigin: func(r *http.Request) bool {
			return server.CheckOrigin == nil || server.CheckOrigin(r)
		},
	}
	return server
}

// NewServerWithConfig validates a server profile before constructing the
// server. Use this when Settings is supplied by the application.
func NewServerWithConfig(config ServerConfig) (*PRUDPServer, error) {
	if config.Settings.PIDSize == 0 {
		config.Settings = DefaultSettings()
	}
	if err := config.Settings.Validate(); err != nil {
		return nil, err
	}
	return NewServer(config), nil
}

// BindEndpoint makes an endpoint available on the server's stream ID.
func (s *PRUDPServer) BindEndpoint(endpoint *Endpoint) {
	if s == nil || endpoint == nil {
		return
	}
	s.mu.Lock()
	s.endpoints[endpoint.StreamID] = endpoint
	s.mu.Unlock()
}

// BindPRUDPEndPoint binds an endpoint using the PRUDP naming convention.
func (s *PRUDPServer) BindPRUDPEndPoint(endpoint *Endpoint) { s.BindEndpoint(endpoint) }

// AddEndpoint creates, configures, and binds an endpoint to the server.
func (s *PRUDPServer) AddEndpoint(streamID byte, accessKey string, protocols ...Protocol) *Endpoint {
	endpoint := NewEndpoint(streamID)
	endpoint.AccessKey = accessKey
	endpoint.RegisterProtocols(protocols...)
	s.BindEndpoint(endpoint)
	return endpoint
}

// Endpoint returns the endpoint bound to a stream ID, if any.
func (s *PRUDPServer) Endpoint(streamID byte) *Endpoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.endpoints[streamID]
}

// ServeHTTP upgrades a WebSocket request and serves its PRUDPLite packets.
func (s *PRUDPServer) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	connection, err := s.upgrader.Upgrade(writer, request, nil)
	if err != nil {
		return
	}
	session := &Session{server: s, conn: connection}
	defer session.close()
	for {
		messageType, data, err := connection.ReadMessage()
		if err != nil {
			return
		}
		if messageType != websocket.BinaryMessage {
			continue
		}
		packet, err := ParsePacket(data)
		if err != nil {
			s.logf("discard malformed packet: %v", err)
			continue
		}
		if err := session.handle(packet); err != nil {
			s.logf("close PRUDPLite session: %v", err)
			return
		}
	}
}

// ListenAndServe starts the WebSocket server on the given HTTP address.
func (s *PRUDPServer) ListenAndServe(address string) error {
	return http.ListenAndServe(address, s)
}

// logf writes a server message when a logger is configured.
func (s *PRUDPServer) logf(format string, values ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, values...)
	}
}

type Session struct {
	ID            uint32
	PID           PID
	ConnectionID  uint32
	NATMapping    uint32
	NATFiltering  uint32
	NATRTTMillis  uint32
	endpoint      *Endpoint
	server        *PRUDPServer
	conn          *websocket.Conn
	writeMu       sync.Mutex
	remote        string
	connectionSig []byte
	sourcePort    byte
	destPort      byte
	sourceType    byte
	destType      byte
	minorVersion  byte
	connected     bool
	packetID      atomic.Uint32
	reassembler   Reassembler
	stationMu     sync.RWMutex
	stations      []StationURL
}

// RemoteAddr returns the peer address associated with the PRUDPLite session.
func (s *Session) RemoteAddr() string { return s.remote }

// Settings returns the NEX profile used by the session's server.
func (s *Session) Settings() Settings {
	if s == nil || s.server == nil {
		return DefaultSettings()
	}
	return s.server.Settings
}

// handle dispatches a parsed packet to the appropriate PRUDPLite handler.
func (s *Session) handle(packet Packet) error {
	s.remote = s.conn.RemoteAddr().String()
	if packet.Type == PacketSYN {
		s.sourcePort, s.destPort = packet.SourcePort, packet.DestPort
		s.sourceType, s.destType = packet.SourceType, packet.DestType
	} else if s.endpoint != nil {
		if packet.SourcePort != s.sourcePort || packet.DestPort != s.destPort ||
			packet.SourceType != s.sourceType || packet.DestType != s.destType {
			return errors.New("nex: PRUDPLite virtual port changed during session")
		}
	}
	switch packet.Type {
	case PacketSYN:
		return s.handleSYN(packet)
	case PacketConnect:
		return s.handleConnect(packet)
	case PacketData:
		return s.handleData(packet)
	case PacketPing:
		return s.send(Packet{Type: PacketPing, Flags: FlagACK, PacketID: packet.PacketID})
	case PacketDisconnect:
		_ = s.send(Packet{Type: PacketDisconnect, Flags: FlagACK, PacketID: packet.PacketID})
		return errors.New("nex: peer disconnected")
	default:
		return nil
	}
}

// handleSYN selects an endpoint and replies with the connection signature.
func (s *Session) handleSYN(packet Packet) error {
	if packet.SourceType != StreamTypeRVSecure || packet.DestType != StreamTypeRVSecure {
		return errors.New("nex: Switch NEX requires the RVSecure stream type")
	}
	s.endpoint = s.server.Endpoint(packet.DestPort)
	if s.endpoint == nil {
		return fmt.Errorf("nex: endpoint %d is not bound", packet.DestPort)
	}
	s.connectionSig = ConnectionSignature(s.remote)
	s.minorVersion = packet.MinorVersion
	if s.minorVersion > s.server.MinorVersion {
		s.minorVersion = s.server.MinorVersion
	}
	return s.send(Packet{Type: PacketSYN, Flags: FlagACK, PacketID: packet.PacketID, MinorVersion: s.minorVersion, ConnectionSignature: s.connectionSig})
}

// handleConnect authenticates and accepts a PRUDPLite CONNECT packet.
func (s *Session) handleConnect(packet Packet) error {
	if s.endpoint == nil || len(s.connectionSig) == 0 {
		return errors.New("nex: CONNECT received before SYN")
	}
	key := s.endpoint.AccessKey
	if key == "" {
		key = s.server.AccessKey
	}
	if !hmac.Equal(packet.Signature, LiteSignature(key, s.connectionSig)) {
		return errors.New("nex: invalid PRUDPLite signature")
	}
	var response []byte
	if s.endpoint.ConnectHandler != nil {
		var result uint32
		response, result = s.endpoint.ConnectHandler(s, packet.Payload)
		if result != 0 {
			return NEXError(result)
		}
	}
	s.ID = s.server.nextID.Add(1)
	if err := s.send(Packet{Type: PacketConnect, Flags: FlagACK, PacketID: packet.PacketID, MinorVersion: s.minorVersion, Payload: response}); err != nil {
		return err
	}
	s.connected = true
	if s.endpoint.OnConnect != nil {
		s.endpoint.OnConnect(s)
	}
	return nil
}

// handleData acknowledges, reassembles, and dispatches incoming DATA packets.
func (s *Session) handleData(packet Packet) error {
	if packet.HasFlag(FlagACK) {
		return nil
	}
	if packet.HasFlag(FlagNeedACK) {
		if err := s.send(Packet{
			Type: PacketData, Flags: FlagACK, PacketID: packet.PacketID,
			FragmentID: packet.FragmentID,
		}); err != nil {
			return err
		}
	}
	complete, ready, err := s.reassembler.Push(packet)
	if err != nil || !ready {
		return err
	}
	return s.dispatchRMC(complete.Payload)
}

// dispatchRMC parses an RMC request and sends its handler's response.
func (s *Session) dispatchRMC(data []byte) error {
	request, err := ParseRMCMessage(s.server.Settings, data)
	if err != nil || request.Mode != RMCModeRequest {
		return errors.New("nex: invalid incoming RMC request")
	}
	handler := s.endpoint.lookup(request.Protocol, request.Method)
	if handler == nil {
		return s.sendRMCError(request.Protocol, request.Method, request.CallID, uint32(ErrCoreNotImplemented))
	}
	parameters, result := handler(s, request.Body)
	if result != 0 {
		return s.sendRMCError(request.Protocol, request.Method, request.CallID, result)
	}
	response, err := NewRMCResponse(s.server.Settings, request.Protocol, request.Method, request.CallID, parameters)
	if err != nil {
		return err
	}
	return s.sendRMC(response)
}

// sendRMCError constructs and sends an RMC error response.
func (s *Session) sendRMCError(protocolID uint16, methodID, callID, result uint32) error {
	response, err := NewRMCError(s.server.Settings, protocolID, methodID, callID, result)
	if err != nil {
		return err
	}
	return s.sendRMC(response)
}

// sendRMC encodes an RMC message and sends it as a reliable DATA packet.
func (s *Session) sendRMC(message RMCMessage) error {
	data, err := message.Encode()
	if err != nil {
		return err
	}
	return s.send(Packet{Type: PacketData, Flags: FlagReliable | FlagNeedACK, Payload: data})
}

// send fragments and writes a packet with the session's reversed port fields.
func (s *Session) send(packet Packet) error {
	packet.SourcePort, packet.DestPort = s.destPort, s.sourcePort
	packet.SourceType, packet.DestType = s.destType, s.sourceType
	parts, err := FragmentPacket(packet, s.server.MaxPacketPayload)
	if err != nil {
		return err
	}
	if packet.Type == PacketData && !packet.HasFlag(FlagACK) {
		end := s.packetID.Add(uint32(len(parts)))
		first := end - uint32(len(parts)) + 1
		for i := range parts {
			parts[i].PacketID = uint16(first + uint32(i))
		}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	for _, part := range parts {
		data, err := part.MarshalBinary()
		if err != nil {
			return err
		}
		if err := s.conn.WriteMessage(websocket.BinaryMessage, data); err != nil {
			return err
		}
	}
	return nil
}

// close runs the disconnect hook and closes the WebSocket.
func (s *Session) close() {
	if s.endpoint != nil && s.endpoint.OnDisconnect != nil && s.connected {
		s.endpoint.OnDisconnect(s)
	}
	_ = s.conn.Close()
}

// Context returns the session context used by endpoint callbacks.
func (s *Session) Context() context.Context { return context.Background() }
