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

// ClientConfig configures a Switch PRUDPLite client.
type ClientConfig struct {
	URL                         string
	SourcePort, DestinationPort byte
	SourceType, DestType        byte
	AccessKey                   string
	MinorVersion                byte
	ConnectPayload              []byte
	MaxFragmentPayload          int
	Headers                     map[string][]string
	Dialer                      *websocket.Dialer
}

// SwitchV1ClientConfig returns the usual Switch authentication endpoint
// settings. Set DestinationPort to 2 when dialing a secure game endpoint.
func SwitchV1ClientConfig(url, accessKey string) ClientConfig {
	return ClientConfig{
		URL:                url,
		SourcePort:         3,
		DestinationPort:    1,
		AccessKey:          accessKey,
		MinorVersion:       3,
		MaxFragmentPayload: 1300,
	}
}

// Client owns one WSS connection and its PRUDPLite sequence state.
type Client struct {
	conn            *websocket.Conn
	cfg             ClientConfig
	seq             atomic.Uint32
	callID          atomic.Uint32
	writeMu         sync.Mutex
	recvMu          sync.Mutex
	callMu          sync.Mutex
	closeOnce       sync.Once
	connected       bool
	minor           byte
	ConnectResponse []byte
	reassembler     Reassembler
}

// Dial opens the underlying WebSocket. Call Connect to perform the PRUDPLite
// handshake before making RMC calls.
func Dial(ctx context.Context, cfg ClientConfig) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.URL == "" {
		return nil, errors.New("nex: URL is required")
	}
	parsedURL, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	if parsedURL.Scheme != "wss" && parsedURL.Scheme != "ws" {
		return nil, errors.New("nex: WebSocket URL must use ws or wss")
	}
	if cfg.SourcePort > 31 || cfg.DestinationPort > 31 {
		return nil, errors.New("nex: PRUDPLite ports must be at most 31")
	}
	if cfg.MaxFragmentPayload <= 0 {
		cfg.MaxFragmentPayload = 1300
	}

	dialer := cfg.Dialer
	if dialer == nil {
		dialer = websocket.DefaultDialer
	}
	conn, _, err := dialer.DialContext(ctx, cfg.URL, cfg.Headers)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn, cfg: cfg}, nil
}

// DialAndConnect opens a PRUDPLite WebSocket and completes the Switch
// handshake. If the handshake fails, the socket is closed before returning.
func DialAndConnect(ctx context.Context, cfg ClientConfig) (*Client, error) {
	client, err := Dial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := client.Connect(ctx); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}

// Connect performs the PRUDPLite SYN/CONNECT exchange and verifies that the
// server's selected minor version does not exceed the requested version.
func (c *Client) Connect(ctx context.Context) error {
	if c.connected {
		return nil
	}
	if err := c.Send(ctx, Packet{
		Type:         TypeSYN,
		MinorVersion: c.cfg.MinorVersion,
	}); err != nil {
		return err
	}

	var connectionSig []byte
	for {
		packet, err := c.Receive(ctx)
		if err != nil {
			return err
		}
		if packet.Type != TypeSYN || packet.Flags&FlagACK == 0 {
			continue
		}
		connectionSig = append([]byte(nil), packet.ConnectionSignature...)
		c.minor = packet.MinorVersion
		break
	}
	if len(connectionSig) != 16 {
		return errors.New("nex: SYN acknowledgement has no connection signature")
	}
	if c.minor > c.cfg.MinorVersion {
		return errors.New("nex: server selected an unsupported minor version")
	}

	proof := LiteSignature(c.cfg.AccessKey, connectionSig)
	if err := c.Send(ctx, Packet{
		Type:         TypeConnect,
		Flags:        FlagNeedACK,
		MinorVersion: c.minor,
		Signature:    proof,
		Payload:      c.cfg.ConnectPayload,
	}); err != nil {
		return err
	}
	for {
		packet, err := c.Receive(ctx)
		if err != nil {
			return err
		}
		if packet.Type == TypeConnect && packet.Flags&FlagACK != 0 {
			c.ConnectResponse = append([]byte(nil), packet.Payload...)
			c.connected = true
			return nil
		}
	}
}

// Call sends one RMC request and waits for its matching response. Calls on one
// connection are serialized; service parameters and result bytes are opaque.
func (c *Client) Call(ctx context.Context, protocol uint16, method uint32, params []byte) (RMCMessage, error) {
	c.callMu.Lock()
	defer c.callMu.Unlock()
	if !c.connected {
		return RMCMessage{}, errors.New("nex: call Connect before Call")
	}

	request := NewRMCRequest(protocol, c.callID.Add(1), method, params)
	payload, err := request.MarshalBinary()
	if err != nil {
		return RMCMessage{}, err
	}
	if err := c.Send(ctx, Packet{Type: TypeData, Flags: FlagReliable | FlagNeedACK, Payload: payload}); err != nil {
		return RMCMessage{}, err
	}

	for {
		packet, err := c.Receive(ctx)
		if err != nil {
			return RMCMessage{}, err
		}
		if packet.Type != TypeData || packet.Flags&FlagACK != 0 {
			continue
		}
		response, err := ParseRMCMessage(packet.Payload)
		if err != nil {
			return RMCMessage{}, err
		}
		if response.CallID != request.CallID {
			continue
		}
		if !response.IsSuccess {
			return response, RMCError{Code: response.ErrorCode}
		}
		return response, nil
	}
}

// Protocol returns a raw client bound to a protocol ID.
func (c *Client) Protocol(protocolID uint16) ProtocolClient {
	return NewProtocolClient(c, protocolID)
}

// TicketGranting returns a typed Ticket Granting client for this connection.
func (c *Client) TicketGranting() *TicketGrantingClient { return NewTicketGrantingClient(c) }

// SecureConnection returns a typed Secure Connection client for this connection.
func (c *Client) SecureConnection() *SecureConnectionClient {
	return NewSecureConnectionClient(c)
}

// NATTraversal returns a typed NAT Traversal client for this connection.
func (c *Client) NATTraversal() *NATTraversalClient { return NewNATTraversalClient(c) }

// Matchmaking returns a typed Matchmaking client for this connection.
func (c *Client) Matchmaking() *MatchmakingClient { return NewMatchmakingClient(c) }

// Ranking returns a typed Ranking client for this connection.
func (c *Client) Ranking() *RankingClient { return NewRankingClient(c) }

// Utility returns a Utility client for this connection.
func (c *Client) Utility() *UtilityClient { return NewUtilityClient(c) }

// Tournament returns the Mario Kart 8 tournament client for this connection.
func (c *Client) Tournament() *TournamentClient { return NewTournamentClient(c) }

// SendRMC sends an RMC request without waiting for a method response. It is
// intended for NEX methods marked no-response by their protocol definition.
func (c *Client) SendRMC(ctx context.Context, protocol uint16, method uint32, params []byte) error {
	if !c.connected {
		return errors.New("nex: call Connect before SendRMC")
	}
	request := NewRMCRequest(protocol, c.callID.Add(1), method, params)
	payload, err := request.MarshalBinary()
	if err != nil {
		return err
	}
	return c.Send(ctx, Packet{Type: TypeData, Flags: FlagReliable | FlagNeedACK, Payload: payload})
}

// Send writes a PRUDPLite packet, splitting DATA payloads when needed.
func (c *Client) Send(ctx context.Context, packet Packet) error {
	packet.SourcePort = c.cfg.SourcePort
	packet.DestPort = c.cfg.DestinationPort
	packet.SourceType = c.cfg.SourceType
	packet.DestType = c.cfg.DestType
	parts, err := FragmentPacket(packet, c.cfg.MaxFragmentPayload)
	if err != nil {
		return err
	}
	for _, part := range parts {
		if part.Type == TypeData && part.Flags&FlagACK == 0 {
			part.PacketID = uint16(c.seq.Add(1))
		}
		if err := c.writePacket(ctx, part); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) writePacket(ctx context.Context, packet Packet) error {
	data, err := packet.Encode()
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.conn.SetWriteDeadline(contextDeadline(ctx)); err != nil {
		return err
	}
	return c.conn.WriteMessage(websocket.BinaryMessage, data)
}

// Receive reads, acknowledges and reassembles PRUDPLite packets.
func (c *Client) Receive(ctx context.Context) (Packet, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.recvMu.Lock()
	defer c.recvMu.Unlock()

	for {
		if err := c.conn.SetReadDeadline(contextDeadline(ctx)); err != nil {
			return Packet{}, err
		}
		stopCancel := context.AfterFunc(ctx, func() {
			_ = c.conn.SetReadDeadline(time.Now())
		})
		messageType, data, err := c.conn.ReadMessage()
		stopCancel()
		_ = c.conn.SetReadDeadline(time.Time{})
		if err != nil {
			return Packet{}, err
		}
		if messageType != websocket.BinaryMessage {
			return Packet{}, fmt.Errorf("nex: expected binary WebSocket frame")
		}
		packet, err := Decode(data)
		if err != nil {
			return Packet{}, err
		}
		if packet.Type == TypeData && packet.Flags&FlagReliable != 0 && packet.Flags&FlagACK == 0 {
			ack := Packet{
				SourcePort: c.cfg.SourcePort,
				DestPort:   c.cfg.DestinationPort,
				Type:       TypeData,
				Flags:      FlagACK,
				PacketID:   packet.PacketID,
			}
			if err := c.writePacket(ctx, ack); err != nil {
				return Packet{}, err
			}
		}
		assembled, complete, err := c.reassembler.Push(packet)
		if err != nil {
			return Packet{}, err
		}
		if complete {
			return assembled, nil
		}
	}
}

// Ping sends a PRUDPLite keepalive packet.
func (c *Client) Ping(ctx context.Context) error {
	return c.Send(ctx, Packet{Type: TypePing})
}

// Disconnect sends a graceful PRUDPLite disconnect request.
func (c *Client) Disconnect(ctx context.Context) error {
	if err := c.Send(ctx, Packet{Type: TypeDisconnect, Flags: FlagReliable | FlagNeedACK}); err != nil {
		return err
	}
	for {
		packet, err := c.Receive(ctx)
		if err != nil {
			return err
		}
		if packet.Type == TypeDisconnect && packet.Flags&FlagACK != 0 {
			return c.Close()
		}
	}
}

// Close closes the WebSocket connection.
func (c *Client) Close() error {
	var err error
	c.closeOnce.Do(func() { err = c.conn.Close() })
	return err
}

func contextDeadline(ctx context.Context) time.Time {
	if ctx == nil {
		return time.Time{}
	}
	deadline, _ := ctx.Deadline()
	return deadline
}
