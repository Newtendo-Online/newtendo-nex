package nex

import "context"

// SwitchClient groups the common Switch protocol clients over one transport.
type SwitchClient struct {
	Transport        *Client
	TicketGranting   *TicketGrantingClient
	SecureConnection *SecureConnectionClient
	NATTraversal     *NATTraversalClient
	Matchmaking      *MatchmakingClient
	Ranking          *RankingClient
	Utility          *UtilityClient
}

func NewSwitchClient(transport *Client) *SwitchClient {
	if transport == nil {
		return nil
	}
	return &SwitchClient{
		Transport:        transport,
		TicketGranting:   NewTicketGrantingClient(transport),
		SecureConnection: NewSecureConnectionClient(transport),
		NATTraversal:     NewNATTraversalClient(transport),
		Matchmaking:      NewMatchmakingClient(transport),
		Ranking:          NewRankingClient(transport),
		Utility:          NewUtilityClient(transport),
	}
}

func (c *SwitchClient) Close() error {
	if c == nil || c.Transport == nil {
		return nil
	}
	return c.Transport.Close()
}

func (c *SwitchClient) Connect(ctx context.Context) error {
	if c == nil || c.Transport == nil {
		return nil
	}
	return c.Transport.Connect(ctx)
}
