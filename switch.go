package nex

import "context"

// SwitchClient is the high-level Nintendo Switch NEX client. Its service
// clients are grouped as fields, so applications can work with protocol
// modules directly while the PRUDPLite transport stays available as Transport.
type SwitchClient struct {
	Transport *Client

	TicketGranting        *TicketGrantingClient
	SecureConnection      *SecureConnectionClient
	NATTraversal          *NATTraversalClient
	RemoteLog             *RemoteLogClient
	Monitoring            *MonitoringClient
	Matchmaking           *MatchmakingClient
	NintendoMatchmaking   *NintendoMatchmakingClient
	Ranking               *RankingClient
	Ranking2              *Ranking2Client
	Utility               *UtilityClient
	DataStore             *DataStoreClient
	Messaging             *MessagingClient
	PersistentStore       *PersistentStoreClient
	AccountManagement     *AccountManagementClient
	NintendoNotifications *NintendoNotificationClient
	Subscriber            *SubscriberClient
	Screening             *ScreeningClient
	Debug                 *DebugClient
	MatchmakeReferee      *MatchmakeRefereeClient
	ServiceItem           *ServiceItemClient
	Tournament            *TournamentClient
}

// NewSwitchClient wraps an established transport with the common Switch
// protocol clients. The transport remains owned by the returned client.
func NewSwitchClient(transport *Client) *SwitchClient {
	if transport == nil {
		return nil
	}
	return &SwitchClient{
		Transport:             transport,
		TicketGranting:        NewTicketGrantingClient(transport),
		SecureConnection:      NewSecureConnectionClient(transport),
		NATTraversal:          NewNATTraversalClient(transport),
		RemoteLog:             NewRemoteLogClient(transport),
		Monitoring:            NewMonitoringClient(transport),
		Matchmaking:           NewMatchmakingClient(transport),
		NintendoMatchmaking:   NewNintendoMatchmakingClient(transport),
		Ranking:               NewRankingClient(transport),
		Ranking2:              NewRanking2Client(transport),
		Utility:               NewUtilityClient(transport),
		DataStore:             NewDataStoreClient(transport),
		Messaging:             NewMessagingClient(transport),
		PersistentStore:       NewPersistentStoreClient(transport),
		AccountManagement:     NewAccountManagementClient(transport),
		NintendoNotifications: NewNintendoNotificationClient(transport),
		Subscriber:            NewSubscriberClient(transport),
		Screening:             NewScreeningClient(transport),
		Debug:                 NewDebugClient(transport),
		MatchmakeReferee:      NewMatchmakeRefereeClient(transport),
		ServiceItem:           NewServiceItemClient(transport),
		Tournament:            NewTournamentClient(transport),
	}
}

// DialSwitch connects to the Switch authentication endpoint using the
// standard PRUDPLite profile.
func DialSwitch(ctx context.Context, url, accessKey string) (*SwitchClient, error) {
	return DialSwitchPort(ctx, url, accessKey, 1)
}

// DialSwitchPort connects to a Switch NEX endpoint by its virtual destination
// port. Port 1 is normally used for authentication and port 2 for game traffic.
func DialSwitchPort(ctx context.Context, url, accessKey string, destinationPort byte) (*SwitchClient, error) {
	config := SwitchV1ClientConfig(url, accessKey)
	config.DestinationPort = destinationPort
	transport, err := DialAndConnect(ctx, config)
	if err != nil {
		return nil, err
	}
	return NewSwitchClient(transport), nil
}

// Close closes the underlying PRUDPLite transport.
func (client *SwitchClient) Close() error {
	if client == nil || client.Transport == nil {
		return nil
	}
	return client.Transport.Close()
}
