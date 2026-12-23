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

// NATProbeRequest describes peer stations for which a probe was requested.
type NATProbeRequest struct {
	Session *Session
	Targets []StationURL
	Local   *StationURL
}

// NATRelaySignatureKey contains relay credentials returned to a NEX client.
type NATRelaySignatureKey struct {
	RelayMode    int32
	Expiration   DateTime
	Address      string
	Port         uint16
	AddressType  int32
	GameServerID uint32
}

// NATTraversalProtocol handles common Switch NAT traversal messages.
type NATTraversalProtocol struct {
	OnProbeRequest func(NATProbeRequest)
	OnResult       func(*Session, uint32, bool, int32, uint32)
	RelayKey       func(*Session) (NATRelaySignatureKey, bool)
}

// ID returns the NEX protocol number for NAT Traversal.
func (*NATTraversalProtocol) ID() uint16 { return ProtocolNATTraversal }

// Register installs all common NAT Traversal method handlers.
func (p *NATTraversalProtocol) Register(endpoint *Endpoint) {
	endpoint.Handle(ProtocolNATTraversal, NATRequestProbeInitiation, p.requestProbe)
	endpoint.Handle(ProtocolNATTraversal, NATInitiateProbe, p.initiateProbe)
	endpoint.Handle(ProtocolNATTraversal, NATRequestProbeInitiationExt, p.requestProbeExt)
	endpoint.Handle(ProtocolNATTraversal, NATReportTraversalResult, p.reportResult)
	endpoint.Handle(ProtocolNATTraversal, NATReportProperties, p.reportProperties)
	endpoint.Handle(ProtocolNATTraversal, NATGetRelaySignatureKey, p.getRelayKey)
	endpoint.Handle(ProtocolNATTraversal, NATReportTraversalResultDetail, p.reportResultDetail)
}

// requestProbe decodes a list of remote StationURLs.
func (p *NATTraversalProtocol) requestProbe(s *Session, params []byte) ([]byte, uint32) {
	r := newSessionReader(s, params)
	targets, ok := readStationList(r)
	if !ok || checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if p.OnProbeRequest != nil {
		p.OnProbeRequest(NATProbeRequest{Session: s, Targets: targets})
	}
	return nil, 0
}

// initiateProbe decodes a request for a single remote StationURL.
func (p *NATTraversalProtocol) initiateProbe(s *Session, params []byte) ([]byte, uint32) {
	r := newSessionReader(s, params)
	var target StationURL
	if target.UnmarshalNEX(r) != nil || checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if p.OnProbeRequest != nil {
		p.OnProbeRequest(NATProbeRequest{Session: s, Targets: []StationURL{target}})
	}
	return nil, 0
}

// requestProbeExt decodes remote stations and the requesting client's local URL.
func (p *NATTraversalProtocol) requestProbeExt(s *Session, params []byte) ([]byte, uint32) {
	r := newSessionReader(s, params)
	targets, ok := readStationList(r)
	if !ok {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	local := new(StationURL)
	if local.UnmarshalNEX(r) != nil || checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if p.OnProbeRequest != nil {
		p.OnProbeRequest(NATProbeRequest{Session: s, Targets: targets, Local: local})
	}
	return nil, 0
}

// reportResult receives the result and round-trip time from a NAT probe.
func (p *NATTraversalProtocol) reportResult(s *Session, params []byte) ([]byte, uint32) {
	return p.decodeResult(s, params, false)
}

// reportResultDetail receives a detailed NAT probe result.
func (p *NATTraversalProtocol) reportResultDetail(s *Session, params []byte) ([]byte, uint32) {
	return p.decodeResult(s, params, true)
}
func (p *NATTraversalProtocol) decodeResult(s *Session, params []byte, detailed bool) ([]byte, uint32) {
	r := newSessionReader(s, params)
	cid := r.Uint32()
	success := r.Bool()
	var detail int32
	if detailed {
		detail = r.Int32()
	}
	rtt := r.Uint32()
	if checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if p.OnResult != nil {
		p.OnResult(s, cid, success, detail, rtt)
	}
	return nil, 0
}

// reportProperties records the client's NAT mapping, filtering, and measured RTT.
func (*NATTraversalProtocol) reportProperties(s *Session, params []byte) ([]byte, uint32) {
	r := newSessionReader(s, params)
	mapping, filtering, rtt := r.Uint32(), r.Uint32(), r.Uint32()
	if checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	s.NATMapping = mapping
	s.NATFiltering = filtering
	s.NATRTTMillis = rtt
	return nil, 0
}

// getRelayKey returns relay signature information supplied by the application.
func (p *NATTraversalProtocol) getRelayKey(s *Session, params []byte) ([]byte, uint32) {
	if len(params) != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if p.RelayKey == nil {
		return nil, uint32(ErrCoreNotImplemented)
	}
	value, ok := p.RelayKey(s)
	if !ok {
		return nil, uint32(ErrCoreNotImplemented)
	}
	w := newSessionWriter(s)
	w.Int32(value.RelayMode)
	w.Uint64(uint64(value.Expiration))
	w.String(value.Address)
	w.Uint16(value.Port)
	w.Int32(value.AddressType)
	w.Uint32(value.GameServerID)
	b, e := w.Bytes()
	if e != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return b, 0
}

// NATTraversalClient calls methods on the NAT Traversal protocol.
type NATTraversalClient struct{ ProtocolClient }

// NewNATTraversalClient creates a NAT Traversal client.
func NewNATTraversalClient(invoker RMCInvoker) *NATTraversalClient {
	return &NATTraversalClient{ProtocolClient: NewProtocolClient(invoker, ProtocolNATTraversal)}
}

// RequestProbeInitiation asks the service to probe several remote stations.
func (c *NATTraversalClient) RequestProbeInitiation(ctx context.Context, targets []StationURL) error {
	return c.CallTyped(ctx, NATRequestProbeInitiation, func(w *StreamOut) error { return writeStationList(w, targets) }, nil)
}

// InitiateProbe asks the service to probe one remote station.
func (c *NATTraversalClient) InitiateProbe(ctx context.Context, target StationURL) error {
	return c.CallTyped(ctx, NATInitiateProbe, target.MarshalNEX, nil)
}

// RequestProbeInitiationExt requests probes with the client's local station URL.
func (c *NATTraversalClient) RequestProbeInitiationExt(ctx context.Context, targets []StationURL, local StationURL) error {
	return c.CallTyped(ctx, NATRequestProbeInitiationExt, func(w *StreamOut) error {
		if err := writeStationList(w, targets); err != nil {
			return err
		}
		return local.MarshalNEX(w)
	}, nil)
}

// ReportTraversalResult reports a probe outcome and its round-trip time.
func (c *NATTraversalClient) ReportTraversalResult(ctx context.Context, cid uint32, success bool, rtt uint32) error {
	return c.CallTyped(ctx, NATReportTraversalResult, func(w *StreamOut) error { w.Uint32(cid); w.Bool(success); w.Uint32(rtt); return w.Err() }, nil)
}

// ReportTraversalResultDetail reports a probe outcome with a detail code.
func (c *NATTraversalClient) ReportTraversalResultDetail(ctx context.Context, cid uint32, success bool, detail int32, rtt uint32) error {
	return c.CallTyped(ctx, NATReportTraversalResultDetail, func(w *StreamOut) error {
		w.Uint32(cid)
		w.Bool(success)
		w.Int32(detail)
		w.Uint32(rtt)
		return w.Err()
	}, nil)
}

// ReportProperties reports the client's observed NAT properties.
func (c *NATTraversalClient) ReportProperties(ctx context.Context, mapping, filtering, rtt uint32) error {
	return c.CallTyped(ctx, NATReportProperties, func(w *StreamOut) error { w.Uint32(mapping); w.Uint32(filtering); w.Uint32(rtt); return w.Err() }, nil)
}

// GetRelaySignatureKey requests the current relay key data.
func (c *NATTraversalClient) GetRelaySignatureKey(ctx context.Context) (NATRelaySignatureKey, error) {
	var value NATRelaySignatureKey
	err := c.CallTyped(ctx, NATGetRelaySignatureKey, nil, func(r *StreamIn) error {
		value = NATRelaySignatureKey{RelayMode: r.Int32(), Expiration: DateTime(r.Uint64()), Address: r.String(), Port: r.Uint16(), AddressType: r.Int32(), GameServerID: r.Uint32()}
		return r.Err()
	})
	return value, err
}

// writeStationList writes a NEX array of StationURLs.
func writeStationList(w *StreamOut, values []StationURL) error {
	w.Uint32(uint32(len(values)))
	for _, value := range values {
		if err := value.MarshalNEX(w); err != nil {
			return err
		}
	}
	return w.Err()
}
