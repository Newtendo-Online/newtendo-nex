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
	SourcePort       byte
	DestinationPort  byte
	MinorVersion     byte
	ConnectPayload   []byte
	MaxPacketPayload int
	Headers          map[string][]string
	Dialer           *websocket.Dialer
}

func DefaultClientConfig(address, accessKey string) ClientConfig {
	settings := NewSettings(accessKey, 0)
	return ClientConfig{
		Settings: settings,
		URL:      address, AccessKey: accessKey,
		SourcePort: 3, DestinationPort: 1,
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
		dialer = websocket.DefaultDialer
	}
	connection, _, err := dialer.DialContext(ctx, config.URL, config.Headers)
	if err != nil {
		return nil, err
	}
	return &Client{conn: connection, cfg: config}, nil
}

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

func DialSwitch(ctx context.Context, address, accessKey string) (*SwitchClient, error) {
	transport, err := DialAndConnect(ctx, DefaultClientConfig(address, accessKey))
	if err != nil {
		return nil, err
	}
	return NewSwitchClient(transport), nil
}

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

func (c *Client) Connect(ctx context.Context) error {
	if c.connected {
		return nil
	}
	if err := c.writePacket(ctx, Packet{Type: PacketSYN, SourcePort: c.cfg.SourcePort, DestPort: c.cfg.DestinationPort, MinorVersion: c.cfg.MinorVersion}); err != nil {
		return err
	}
	var synAck Packet
	for {
		packet, err := c.Receive(ctx)
		if err != nil {
			return err
		}
		if packet.Type == PacketSYN && packet.HasFlag(FlagACK) {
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
		SourcePort: c.cfg.SourcePort, DestPort: c.cfg.DestinationPort,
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
			c.connectResponse = append([]byte(nil), packet.Payload...)
			c.connected = true
			return nil
		}
	}
}

func (c *Client) ConnectResponse() []byte { return append([]byte(nil), c.connectResponse...) }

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

func (c *Client) Send(ctx context.Context, packet Packet) error {
	if c.conn == nil {
		return errors.New("nex: client is closed")
	}
	if packet.Type == PacketData && !packet.HasFlag(FlagACK) {
		packet.SourcePort = c.cfg.SourcePort
		packet.DestPort = c.cfg.DestinationPort
		packet.PacketID = uint16(c.packetID.Add(1))
	}
	parts, err := FragmentPacket(packet, c.cfg.MaxPacketPayload)
	if err != nil {
		return err
	}
	for _, part := range parts {
		if err := c.writePacket(ctx, part); err != nil {
			return err
		}
	}
	return nil
}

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

func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}
