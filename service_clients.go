package nex

import "context"

const (
	NATRequestProbeInitiation      uint32 = 0x01
	NATInitiateProbe               uint32 = 0x02
	NATRequestProbeInitiationExt   uint32 = 0x03
	NATReportTraversalResult       uint32 = 0x04
	NATReportProperties            uint32 = 0x05
	NATGetRelaySignatureKey        uint32 = 0x06
	NATReportTraversalResultDetail uint32 = 0x07
)

const (
	RankingUploadScore      uint32 = 0x01
	RankingDeleteScore      uint32 = 0x02
	RankingDeleteAllScores  uint32 = 0x03
	RankingUploadCommonData uint32 = 0x04
	RankingDeleteCommonData uint32 = 0x05
	RankingGetCommonData    uint32 = 0x06
)

type NATProbeRequest struct {
	Session *Session
	Targets []StationURL
	Local   *StationURL
}

type NATTraversalProtocol struct {
	OnProbeRequest func(NATProbeRequest)
}

func (*NATTraversalProtocol) ID() uint16 { return ProtocolNATTraversal }

func (p *NATTraversalProtocol) Register(endpoint *Endpoint) {
	endpoint.Handle(ProtocolNATTraversal, NATRequestProbeInitiation, p.requestProbe)
	endpoint.Handle(ProtocolNATTraversal, NATInitiateProbe, p.initiateProbe)
	endpoint.Handle(ProtocolNATTraversal, NATReportProperties, p.reportProperties)
}

func (p *NATTraversalProtocol) requestProbe(session *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	count := reader.Uint32()
	if count > 32 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	targets := make([]StationURL, 0, count)
	for i := uint32(0); i < count; i++ {
		var target StationURL
		if target.UnmarshalNEX(reader) != nil {
			return nil, uint32(ErrCoreInvalidArgument)
		}
		targets = append(targets, target)
	}
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if p.OnProbeRequest != nil {
		p.OnProbeRequest(NATProbeRequest{Session: session, Targets: targets})
	}
	return nil, 0
}

func (p *NATTraversalProtocol) initiateProbe(session *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	var target StationURL
	if target.UnmarshalNEX(reader) != nil || checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if p.OnProbeRequest != nil {
		p.OnProbeRequest(NATProbeRequest{Session: session, Targets: []StationURL{target}})
	}
	return nil, 0
}

func (*NATTraversalProtocol) reportProperties(session *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	session.NATMapping = reader.Uint32()
	session.NATFiltering = reader.Uint32()
	session.NATRTTMillis = reader.Uint32()
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return nil, 0
}

type NATTraversalClient struct{ ProtocolClient }

func NewNATTraversalClient(invoker RMCInvoker) *NATTraversalClient {
	return &NATTraversalClient{ProtocolClient: NewProtocolClient(invoker, ProtocolNATTraversal)}
}

func (c *NATTraversalClient) RequestProbeInitiation(ctx context.Context, targets []StationURL) error {
	return c.CallTyped(ctx, NATRequestProbeInitiation, encodeStationList(targets), nil)
}

func (c *NATTraversalClient) InitiateProbe(ctx context.Context, target StationURL) error {
	return c.CallTyped(ctx, NATInitiateProbe, target.MarshalNEX, nil)
}

type MatchmakingClient struct{ ProtocolClient }

func NewMatchmakingClient(invoker RMCInvoker) *MatchmakingClient {
	return &MatchmakingClient{ProtocolClient: NewProtocolClient(invoker, ProtocolMatchmaking)}
}

// MatchmakingProtocol registers title-owned matchmaking method handlers.
// Matchmaking method schemas differ between Switch games, so the library does
// not assign one game's argument layout to every title.
type MatchmakingProtocol struct {
	Handlers map[uint32]MethodHandler
}

func (*MatchmakingProtocol) ID() uint16 { return ProtocolMatchmaking }

func (p *MatchmakingProtocol) Register(endpoint *Endpoint) {
	registerMethodMap(endpoint, ProtocolMatchmaking, p.Handlers)
}

type RankingClient struct{ ProtocolClient }

func NewRankingClient(invoker RMCInvoker) *RankingClient {
	return &RankingClient{ProtocolClient: NewProtocolClient(invoker, ProtocolRanking)}
}

// RankingProtocol registers title-owned ranking method handlers. A backend
// can use the shared ranking method IDs below and provide storage policy in
// each handler.
type RankingProtocol struct {
	Handlers map[uint32]MethodHandler
}

func (*RankingProtocol) ID() uint16 { return ProtocolRanking }

func (p *RankingProtocol) Register(endpoint *Endpoint) {
	registerMethodMap(endpoint, ProtocolRanking, p.Handlers)
}

// UtilityProtocol registers utility methods implemented by the application.
// NEX Utility method availability depends on the Switch service version.
type UtilityProtocol struct {
	Handlers map[uint32]MethodHandler
}

func (*UtilityProtocol) ID() uint16 { return ProtocolUtility }

func (p *UtilityProtocol) Register(endpoint *Endpoint) {
	registerMethodMap(endpoint, ProtocolUtility, p.Handlers)
}

func registerMethodMap(endpoint *Endpoint, protocolID uint16, handlers map[uint32]MethodHandler) {
	for methodID, handler := range handlers {
		endpoint.Handle(protocolID, methodID, handler)
	}
}

type UtilityClient struct{ ProtocolClient }

func NewUtilityClient(invoker RMCInvoker) *UtilityClient {
	return &UtilityClient{ProtocolClient: NewProtocolClient(invoker, ProtocolUtility)}
}
