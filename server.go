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

func NewPRUDPServer() *PRUDPServer {
	return NewServer(ServerConfig{Settings: DefaultSettings(), MinorVersion: 3})
}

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
	server.upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool {
		return server.CheckOrigin == nil || server.CheckOrigin(r)
	}}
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

func (s *PRUDPServer) BindEndpoint(endpoint *Endpoint) {
	if s == nil || endpoint == nil {
		return
	}
	s.mu.Lock()
	s.endpoints[endpoint.StreamID] = endpoint
	s.mu.Unlock()
}

func (s *PRUDPServer) BindPRUDPEndPoint(endpoint *Endpoint) { s.BindEndpoint(endpoint) }

func (s *PRUDPServer) AddEndpoint(streamID byte, accessKey string, protocols ...Protocol) *Endpoint {
	endpoint := NewEndpoint(streamID)
	endpoint.AccessKey = accessKey
	endpoint.RegisterProtocols(protocols...)
	s.BindEndpoint(endpoint)
	return endpoint
}

func (s *PRUDPServer) Endpoint(streamID byte) *Endpoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.endpoints[streamID]
}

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

func (s *PRUDPServer) ListenAndServe(address string) error {
	return http.ListenAndServe(address, s)
}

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

func (s *Session) RemoteAddr() string { return s.remote }

func (s *Session) Settings() Settings {
	if s == nil || s.server == nil {
		return DefaultSettings()
	}
	return s.server.Settings
}

func (s *Session) handle(packet Packet) error {
	s.remote = s.conn.RemoteAddr().String()
	s.sourcePort, s.destPort = packet.DestPort, packet.SourcePort
	s.sourceType, s.destType = packet.DestType, packet.SourceType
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

func (s *Session) handleSYN(packet Packet) error {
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

func (s *Session) handleData(packet Packet) error {
	if packet.HasFlag(FlagACK) {
		return nil
	}
	if packet.HasFlag(FlagNeedACK) {
		if err := s.send(Packet{Type: PacketData, Flags: FlagACK, PacketID: packet.PacketID}); err != nil {
			return err
		}
	}
	complete, ready, err := s.reassembler.Push(packet)
	if err != nil || !ready {
		return err
	}
	return s.dispatchRMC(complete.Payload)
}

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

func (s *Session) sendRMCError(protocolID uint16, methodID, callID, result uint32) error {
	response, err := NewRMCError(s.server.Settings, protocolID, methodID, callID, result)
	if err != nil {
		return err
	}
	return s.sendRMC(response)
}

func (s *Session) sendRMC(message RMCMessage) error {
	data, err := message.Encode()
	if err != nil {
		return err
	}
	return s.send(Packet{Type: PacketData, Flags: FlagReliable | FlagNeedACK, Payload: data})
}

func (s *Session) send(packet Packet) error {
	packet.SourcePort, packet.DestPort = s.destPort, s.sourcePort
	packet.SourceType, packet.DestType = s.destType, s.sourceType
	if packet.Type == PacketData && !packet.HasFlag(FlagACK) {
		packet.PacketID = uint16(s.packetID.Add(1))
	}
	parts, err := FragmentPacket(packet, s.server.MaxPacketPayload)
	if err != nil {
		return err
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

func (s *Session) close() {
	if s.endpoint != nil && s.endpoint.OnDisconnect != nil && s.connected {
		s.endpoint.OnDisconnect(s)
	}
	_ = s.conn.Close()
}

func (s *Session) Context() context.Context { return context.Background() }
