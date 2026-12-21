package nex

import "context"

// NATProbeRequest describes a traversal request that the application can
// forward to its relay or peer coordination layer.
type NATProbeRequest struct {
	Method  uint32
	Targets []StationURL
	Local   *StationURL
}

// NATTraversalProtocol handles common NAT reports and exposes probe requests
// to an application supplied bridge. The transport does not invent a relay.
type NATTraversalProtocol struct {
	OnProbeRequest func(*Session, NATProbeRequest)
	RelayKey       *RelaySignatureKey
}

func (*NATTraversalProtocol) ID() uint16 { return ProtocolNATTraversal }

func (protocol *NATTraversalProtocol) RegisterEndpoint(endpoint *Endpoint) {
	if endpoint == nil {
		return
	}
	endpoint.Handle(uint32(ProtocolNATTraversal), NATMethodRequestProbeInitiation, protocol.requestProbeInitiation)
	endpoint.Handle(uint32(ProtocolNATTraversal), NATMethodInitiateProbe, protocol.initiateProbe)
	endpoint.Handle(uint32(ProtocolNATTraversal), NATMethodRequestProbeInitiationExt, protocol.requestProbeInitiationExt)
	endpoint.Handle(uint32(ProtocolNATTraversal), NATMethodReportTraversalResult, protocol.reportTraversalResult)
	endpoint.Handle(uint32(ProtocolNATTraversal), NATMethodReportProperties, protocol.reportProperties)
	endpoint.Handle(uint32(ProtocolNATTraversal), NATMethodGetRelaySignatureKey, protocol.getRelaySignatureKey)
	endpoint.Handle(uint32(ProtocolNATTraversal), NATMethodReportTraversalResultDetail, protocol.reportTraversalResultDetail)
}

func (protocol *NATTraversalProtocol) requestProbeInitiation(ctx context.Context, session *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	targets, err := readStationURLList(reader)
	if err != nil || reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.notifyProbe(session, NATProbeRequest{Method: NATMethodRequestProbeInitiation, Targets: targets})
	return nil, 0
}

func (protocol *NATTraversalProtocol) initiateProbe(_ context.Context, session *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	var target StationURL
	err := target.UnmarshalNEX(reader)
	if err != nil || reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.notifyProbe(session, NATProbeRequest{Method: NATMethodInitiateProbe, Targets: []StationURL{target}})
	return nil, 0
}

func (protocol *NATTraversalProtocol) requestProbeInitiationExt(_ context.Context, session *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	targets, err := readStationURLList(reader)
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	local := new(StationURL)
	if err := local.UnmarshalNEX(reader); err != nil || reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.notifyProbe(session, NATProbeRequest{Method: NATMethodRequestProbeInitiationExt, Targets: targets, Local: local})
	return nil, 0
}

func (protocol *NATTraversalProtocol) reportTraversalResult(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	_ = reader.Uint32()
	_ = reader.Bool()
	_ = reader.Uint32()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return nil, 0
}

func (protocol *NATTraversalProtocol) reportTraversalResultDetail(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	_ = reader.Uint32()
	_ = reader.Bool()
	_ = reader.Int32()
	_ = reader.Uint32()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return nil, 0
}

func (protocol *NATTraversalProtocol) reportProperties(_ context.Context, session *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	mapping, filtering, rtt := reader.Uint32(), reader.Uint32(), reader.Uint32()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	session.NATMapping, session.NATFiltering, session.NATRTTMillis = mapping, filtering, rtt
	if session.endpoint != nil && session.endpoint.OnNATProperties != nil {
		session.endpoint.OnNATProperties(session.PID, mapping, filtering, rtt)
	}
	return nil, 0
}

func (protocol *NATTraversalProtocol) getRelaySignatureKey(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	if len(params) != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if protocol.RelayKey == nil {
		return nil, uint32(ErrCoreNotImplemented)
	}
	writer := NewWriter()
	writer.Int32(protocol.RelayKey.RelayMode)
	writer.Uint64(uint64(protocol.RelayKey.CurrentTime))
	writer.String(protocol.RelayKey.Address)
	writer.Uint16(protocol.RelayKey.Port)
	writer.Int32(protocol.RelayKey.RelayAddressType)
	writer.Uint32(protocol.RelayKey.GameServerID)
	data, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return data, 0
}

func (protocol *NATTraversalProtocol) notifyProbe(session *Session, request NATProbeRequest) {
	if protocol.OnProbeRequest != nil {
		protocol.OnProbeRequest(session, request)
	}
}
