package nex

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

type ClientConfig struct {
	Settings         Settings
	URL              string
	AccessKey        string
	SourceType       uint8
	SourcePort       byte
	DestinationType  uint8
	DestinationPort  byte
	MinorVersion     byte
	ConnectPayload   []byte
	MaxPacketPayload int
	Headers          map[string][]string
	Dialer           *websocket.Dialer
}

// DefaultClientConfig builds a client profile for Switch PRUDPLite over WebSocket.
func DefaultClientConfig(address, accessKey string) ClientConfig {
	settings := NewSettings(accessKey, 40000)
	return ClientConfig{
		Settings: settings,
		URL:      address, AccessKey: accessKey,
		SourceType: StreamTypeRVSecure, SourcePort: 3,
		DestinationType: StreamTypeRVSecure, DestinationPort: 1,
		MinorVersion: 3, MaxPacketPayload: settings.FragmentSize,
	}
}

type Client struct {
	conn            *websocket.Conn
	cfg             ClientConfig
	connected       bool
	connectResponse []byte
	connectionSig   []byte
	writeMu         sync.Mutex
	callMu          sync.Mutex
	packetID        atomic.Uint32
	callID          atomic.Uint32
	reassembler     Reassembler
}

// Dial opens the WebSocket transport without performing the PRUDPLite handshake.
func Dial(ctx context.Context, config ClientConfig) (*Client, error) {
	if config.URL == "" {
		return nil, errors.New("nex: WebSocket URL is required")
	}
	parsed, err := url.Parse(config.URL)
	if err != nil || parsed.Scheme != "ws" && parsed.Scheme != "wss" {
		return nil, errors.New("nex: WebSocket URL must use ws or wss")
	}
	if config.SourcePort > 31 || config.DestinationPort > 31 {
		return nil, errors.New("nex: PRUDPLite virtual port exceeds 31")
	}
	if config.SourceType == 0 {
		config.SourceType = StreamTypeRVSecure
	}
	if config.DestinationType == 0 {
		config.DestinationType = StreamTypeRVSecure
	}
	if config.SourceType > 15 || config.DestinationType > 15 {
		return nil, errors.New("nex: PRUDPLite stream type exceeds 15")
	}
	if config.Settings.PIDSize == 0 {
		config.Settings = DefaultSettings()
	}
	if err := config.Settings.Validate(); err != nil {
		return nil, err
	}
	if config.Settings.AccessKey == "" {
		config.Settings.AccessKey = config.AccessKey
	} else {
		config.AccessKey = config.Settings.AccessKey
	}
	if config.MaxPacketPayload <= 0 {
		config.MaxPacketPayload = config.Settings.FragmentSize
	}
	dialer := config.Dialer
	if dialer == nil {
		defaultDialer := *websocket.DefaultDialer
		defaultDialer.Subprotocols = []string{"NEX"}
		dialer = &defaultDialer
	} else if len(dialer.Subprotocols) == 0 {
		dialerCopy := *dialer
		dialerCopy.Subprotocols = []string{"NEX"}
		dialer = &dialerCopy
	}
	connection, _, err := dialer.DialContext(ctx, config.URL, config.Headers)
	if err != nil {
		return nil, err
	}
	return &Client{conn: connection, cfg: config}, nil
}

// DialAndConnect opens the transport and completes the PRUDPLite handshake.
func DialAndConnect(ctx context.Context, config ClientConfig) (*Client, error) {
	client, err := Dial(ctx, config)
	if err != nil {
		return nil, err
	}
	if err := client.Connect(ctx); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}

// DialSwitch connects a Switch client to the default authentication endpoint.
func DialSwitch(ctx context.Context, address, accessKey string) (*SwitchClient, error) {
	transport, err := DialAndConnect(ctx, DefaultClientConfig(address, accessKey))
	if err != nil {
		return nil, err
	}
	return NewSwitchClient(transport), nil
}

// DialSwitchPort connects a Switch client to a service endpoint and sends its CONNECT payload.
func DialSwitchPort(ctx context.Context, address, accessKey string, port byte, connectPayload []byte) (*SwitchClient, error) {
	config := DefaultClientConfig(address, accessKey)
	config.DestinationPort = port
	config.ConnectPayload = append([]byte(nil), connectPayload...)
	transport, err := DialAndConnect(ctx, config)
	if err != nil {
		return nil, err
	}
	return NewSwitchClient(transport), nil
}

// Connect performs the PRUDPLite SYN and CONNECT handshake once.
func (c *Client) Connect(ctx context.Context) error {
	if c.connected {
		return nil
	}
	if err := c.writePacket(ctx, Packet{
		Type: PacketSYN, SourceType: c.cfg.SourceType, SourcePort: c.cfg.SourcePort,
		DestType: c.cfg.DestinationType, DestPort: c.cfg.DestinationPort,
		MinorVersion: c.cfg.MinorVersion,
	}); err != nil {
		return err
	}
	var synAck Packet
	for {
		packet, err := c.Receive(ctx)
		if err != nil {
			return err
		}
		if packet.Type == PacketSYN && packet.HasFlag(FlagACK) {
			if !c.isServerPacket(packet) {
				return errors.New("nex: PRUDPLite SYN response has unexpected virtual ports")
			}
			synAck = packet
			break
		}
	}
	if synAck.MinorVersion > c.cfg.MinorVersion || len(synAck.ConnectionSignature) != 16 {
		return errors.New("nex: invalid PRUDPLite SYN response")
	}
	c.connectionSig = synAck.ConnectionSignature
	connect := Packet{
		Type: PacketConnect, Flags: FlagNeedACK,
		SourceType: c.cfg.SourceType, SourcePort: c.cfg.SourcePort,
		DestType: c.cfg.DestinationType, DestPort: c.cfg.DestinationPort,
		MinorVersion: synAck.MinorVersion,
		Signature:    LiteSignature(c.cfg.Settings.AccessKey, c.connectionSig),
		Payload:      append([]byte(nil), c.cfg.ConnectPayload...),
	}
	if err := c.writePacket(ctx, connect); err != nil {
		return err
	}
	for {
		packet, err := c.Receive(ctx)
		if err != nil {
			return err
		}
		if packet.Type == PacketConnect && packet.HasFlag(FlagACK) {
			if !c.isServerPacket(packet) {
				return errors.New("nex: PRUDPLite CONNECT response has unexpected virtual ports")
			}
			c.connectResponse = append([]byte(nil), packet.Payload...)
			c.connected = true
			return nil
		}
	}
}

// ConnectResponse returns a copy of the payload returned by the CONNECT handshake.
func (c *Client) ConnectResponse() []byte { return append([]byte(nil), c.connectResponse...) }

// Call sends one RMC request and waits for the response with the matching call ID.
func (c *Client) Call(ctx context.Context, protocolID uint16, methodID uint32, parameters []byte) (RMCMessage, error) {
	c.callMu.Lock()
	defer c.callMu.Unlock()
	if !c.connected {
		return RMCMessage{}, errors.New("nex: call Connect before Call")
	}
	request, err := NewRMCRequest(c.cfg.Settings, protocolID, methodID, c.callID.Add(1), parameters)
	if err != nil {
		return RMCMessage{}, err
	}
	data, err := request.Encode()
	if err != nil {
		return RMCMessage{}, err
	}
	if err := c.Send(ctx, Packet{Type: PacketData, Flags: FlagReliable | FlagNeedACK, Payload: data}); err != nil {
		return RMCMessage{}, err
	}
	for {
		packet, err := c.Receive(ctx)
		if err != nil {
			return RMCMessage{}, err
		}
		if packet.Type != PacketData || packet.HasFlag(FlagACK) {
			continue
		}
		if !c.isServerPacket(packet) {
			return RMCMessage{}, errors.New("nex: received DATA on unexpected PRUDPLite virtual ports")
		}
		if packet.HasFlag(FlagNeedACK) {
			ack := Packet{
				Type: PacketData, Flags: FlagACK,
				SourceType: packet.DestType, SourcePort: packet.DestPort,
				DestType: packet.SourceType, DestPort: packet.SourcePort,
				PacketID: packet.PacketID, FragmentID: packet.FragmentID,
			}
			if err := c.writePacket(ctx, ack); err != nil {
				return RMCMessage{}, err
			}
		}
		complete, ready, err := c.reassembler.Push(packet)
		if err != nil {
			return RMCMessage{}, err
		}
		if !ready {
			continue
		}
		response, err := ParseRMCMessage(c.cfg.Settings, complete.Payload)
		if err != nil {
			return RMCMessage{}, err
		}
		if response.CallID != request.CallID {
			continue
		}
		if response.Mode != RMCModeResponse {
			return RMCMessage{}, errors.New("nex: received RMC request while waiting for response")
		}
		if response.Result != -1 {
			return response, NEXError(uint32(response.Result))
		}
		return response, nil
	}
}

// isServerPacket checks that an incoming packet uses the reverse virtual ports.
func (c *Client) isServerPacket(packet Packet) bool {
	return packet.SourceType == c.cfg.DestinationType &&
		packet.DestType == c.cfg.SourceType &&
		packet.SourcePort == c.cfg.DestinationPort &&
		packet.DestPort == c.cfg.SourcePort
}

// Send fragments and writes a PRUDPLite packet to the WebSocket connection.
func (c *Client) Send(ctx context.Context, packet Packet) error {
	if c.conn == nil {
		return errors.New("nex: client is closed")
	}
	if packet.Type == PacketData && !packet.HasFlag(FlagACK) {
		packet.SourceType = c.cfg.SourceType
		packet.SourcePort = c.cfg.SourcePort
		packet.DestType = c.cfg.DestinationType
		packet.DestPort = c.cfg.DestinationPort
		packet.PacketID = uint16(c.packetID.Add(1))
	}
	parts, err := FragmentPacket(packet, c.cfg.MaxPacketPayload)
	if err != nil {
		return err
	}
	if packet.Type == PacketData && !packet.HasFlag(FlagACK) {
		end := c.packetID.Add(uint32(len(parts)))
		first := end - uint32(len(parts)) + 1
		for i := range parts {
			parts[i].PacketID = uint16(first + uint32(i))
		}
	}
	for _, part := range parts {
		if err := c.writePacket(ctx, part); err != nil {
			return err
		}
	}
	return nil
}

// writePacket marshals one packet and writes it as a binary WebSocket frame.
func (c *Client) writePacket(ctx context.Context, packet Packet) error {
	data, err := packet.MarshalBinary()
	if err != nil {
		return err
	}
	deadline, ok := ctx.Deadline()
	if ok {
		_ = c.conn.SetWriteDeadline(deadline)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.conn.WriteMessage(websocket.BinaryMessage, data)
}

// Receive reads and parses the next binary PRUDPLite WebSocket frame.
func (c *Client) Receive(ctx context.Context) (Packet, error) {
	if c.conn == nil {
		return Packet{}, errors.New("nex: client is closed")
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetReadDeadline(deadline)
	} else {
		_ = c.conn.SetReadDeadline(time.Time{})
	}
	messageType, data, err := c.conn.ReadMessage()
	if err != nil {
		return Packet{}, err
	}
	if messageType != websocket.BinaryMessage {
		return Packet{}, fmt.Errorf("nex: received non-binary WebSocket frame")
	}
	return ParsePacket(data)
}

// Close shuts down the underlying WebSocket connection.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}
