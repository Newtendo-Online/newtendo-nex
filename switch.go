package nex

import "context"

// SwitchClient groups the common Switch protocol clients over one transport.
type SwitchClient struct {
	Transport        *Client
	TicketGranting   *TicketGrantingClient
	SecureConnection *SecureConnectionClient
	NATTraversal     *NATTraversalClient
	//Matchmaking      *MatchmakingClient
	Ranking *RankingClient
	Utility *UtilityClient
}

// NewSwitchClient creates typed protocol clients over one PRUDPLite transport.
func NewSwitchClient(transport *Client) *SwitchClient {
	if transport == nil {
		return nil
	}
	return &SwitchClient{
		Transport:        transport,
		TicketGranting:   NewTicketGrantingClientWithSettings(transport, transport.cfg.Settings),
		SecureConnection: NewSecureConnectionClient(transport),
		NATTraversal:     NewNATTraversalClient(transport),
		//Matchmaking:      NewMatchmakingClient(transport),
		Ranking: NewRankingClient(transport),
		Utility: NewUtilityClient(transport),
	}
}

// Close shuts down the transport shared by the protocol clients.
func (c *SwitchClient) Close() error {
	if c == nil || c.Transport == nil {
		return nil
	}
	return c.Transport.Close()
}

// Connect performs the transport handshake when it has not already completed.
func (c *SwitchClient) Connect(ctx context.Context) error {
	if c == nil || c.Transport == nil {
		return nil
	}
	return c.Transport.Connect(ctx)
}
