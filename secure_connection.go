package nex

import "context"

const (
	SecureConnectionRegister              uint32 = 0x01
	SecureConnectionRequestConnectionData uint32 = 0x02
	SecureConnectionRequestURLs           uint32 = 0x03
	SecureConnectionRegisterEx            uint32 = 0x04
	SecureConnectionTestConnectivity      uint32 = 0x05
	SecureConnectionUpdateURLs            uint32 = 0x06
	SecureConnectionReplaceURL            uint32 = 0x07
	SecureConnectionSendReport            uint32 = 0x08
)

// ConnectionData pairs a NEX StationURL with its server-assigned connection ID.
type ConnectionData struct {
	StationURL   StationURL
	ConnectionID uint32
}

// MarshalNEX writes a connection URL and ID as a NEX structure.
func (value ConnectionData) MarshalNEX(stream *StreamOut) error {
	return marshalNEXStructure(stream, func(fields *StreamOut) error {
		if err := value.StationURL.MarshalNEX(fields); err != nil {
			return err
		}
		fields.Uint32(value.ConnectionID)
		return fields.Err()
	})
}

// UnmarshalNEX reads a connection URL and ID from a NEX structure.
func (value *ConnectionData) UnmarshalNEX(stream *StreamIn) error {
	return unmarshalNEXStructure(stream, func(fields *StreamIn) error {
		if err := value.StationURL.UnmarshalNEX(fields); err != nil {
			return err
		}
		value.ConnectionID = fields.Uint32()
		return fields.Err()
	})
}

// SecureConnectionProtocol implements common Switch Secure Connection methods.
// Application callbacks provide session lookup and game/service-specific reports.
type SecureConnectionProtocol struct {
	PublicURL             StationURL
	ResolveConnectionData func(*Session, uint32, uint32) ([]ConnectionData, bool)
	ResolveURLs           func(*Session, uint32, uint32) ([]StationURL, bool)
	RegisterHandler       func(*Session, []StationURL, *DataHolder) (uint32, StationURL, uint32)
	OnReport              func(*Session, uint32, []byte)
}

// ID returns the NEX protocol number for Secure Connection.
func (*SecureConnectionProtocol) ID() uint16 { return ProtocolSecureConnection }

// Register installs all common Secure Connection method handlers.
func (p *SecureConnectionProtocol) Register(endpoint *Endpoint) {
	endpoint.Handle(ProtocolSecureConnection, SecureConnectionRegister, func(s *Session, b []byte) ([]byte, uint32) { return p.register(s, b, false) })
	endpoint.Handle(ProtocolSecureConnection, SecureConnectionRegisterEx, func(s *Session, b []byte) ([]byte, uint32) { return p.register(s, b, true) })
	endpoint.Handle(ProtocolSecureConnection, SecureConnectionRequestConnectionData, p.requestConnectionData)
	endpoint.Handle(ProtocolSecureConnection, SecureConnectionRequestURLs, p.requestURLs)
	endpoint.Handle(ProtocolSecureConnection, SecureConnectionTestConnectivity, p.testConnectivity)
	endpoint.Handle(ProtocolSecureConnection, SecureConnectionUpdateURLs, p.updateURLs)
	endpoint.Handle(ProtocolSecureConnection, SecureConnectionReplaceURL, p.replaceURL)
	endpoint.Handle(ProtocolSecureConnection, SecureConnectionSendReport, p.sendReport)
}

// register accepts the client's station URLs and returns its connection ID and public URL.
func (p *SecureConnectionProtocol) register(session *Session, params []byte, extended bool) ([]byte, uint32) {
	r := newSessionReader(session, params)
	stations, ok := readStationList(r)
	if !ok {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	var custom *DataHolder
	if extended {
		custom = &DataHolder{}
		if err := custom.UnmarshalNEX(r); err != nil {
			return nil, uint32(ErrCoreInvalidArgument)
		}
	}
	if checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	cid, public, result := session.ConnectionID, p.PublicURL, uint32(0)
	if p.RegisterHandler != nil {
		cid, public, result = p.RegisterHandler(session, stations, custom)
	}
	if result != 0 {
		return nil, result
	}
	if public.Scheme == "" {
		public = *NewStationURL("prudp")
	}
	session.stationMu.Lock()
	session.stations = append([]StationURL(nil), stations...)
	session.stationMu.Unlock()
	w := newSessionWriter(session)
	w.Uint32(cid)
	if err := public.MarshalNEX(w); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	b, err := w.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return b, 0
}

// requestConnectionData returns connection records for a requested principal.
func (p *SecureConnectionProtocol) requestConnectionData(s *Session, params []byte) ([]byte, uint32) {
	r := newSessionReader(s, params)
	cid, pid := r.Uint32(), r.Uint32()
	if checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if p.ResolveConnectionData == nil {
		return nil, uint32(ErrCoreNotImplemented)
	}
	values, found := p.ResolveConnectionData(s, cid, pid)
	return encodeConnectionDataList(s, found, values)
}

// requestURLs returns StationURLs for a requested principal.
func (p *SecureConnectionProtocol) requestURLs(s *Session, params []byte) ([]byte, uint32) {
	r := newSessionReader(s, params)
	cid, pid := r.Uint32(), r.Uint32()
	if checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if p.ResolveURLs == nil {
		return nil, uint32(ErrCoreNotImplemented)
	}
	values, found := p.ResolveURLs(s, cid, pid)
	return encodeStationResult(s, found, values)
}

// testConnectivity validates the empty connectivity-check request.
func (*SecureConnectionProtocol) testConnectivity(_ *Session, params []byte) ([]byte, uint32) {
	if len(params) != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return nil, 0
}

// updateURLs replaces the registered station URL list for this session.
func (*SecureConnectionProtocol) updateURLs(s *Session, params []byte) ([]byte, uint32) {
	r := newSessionReader(s, params)
	stations, ok := readStationList(r)
	if !ok || checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	s.stationMu.Lock()
	s.stations = stations
	s.stationMu.Unlock()
	return nil, 0
}

// replaceURL replaces one registered StationURL with another.
func (*SecureConnectionProtocol) replaceURL(s *Session, params []byte) ([]byte, uint32) {
	r := newSessionReader(s, params)
	var oldURL, newURL StationURL
	if oldURL.UnmarshalNEX(r) != nil || newURL.UnmarshalNEX(r) != nil || checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	s.stationMu.Lock()
	defer s.stationMu.Unlock()
	for i := range s.stations {
		if s.stations[i].String() == oldURL.String() {
			s.stations[i] = newURL
			return nil, 0
		}
	}
	return nil, uint32(ErrCoreInvalidArgument)
}

// sendReport forwards a client report to the application callback.
func (p *SecureConnectionProtocol) sendReport(s *Session, params []byte) ([]byte, uint32) {
	r := newSessionReader(s, params)
	reportID, data := r.Uint32(), r.QBuffer()
	if checkMethodPayload(r) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	if p.OnReport != nil {
		p.OnReport(s, reportID, data)
	}
	return nil, 0
}

// readStationList decodes a bounded list of StationURLs.
func readStationList(r *StreamIn) ([]StationURL, bool) {
	count := r.Uint32()
	if r.Err() != nil || count > 256 || uint64(count) > uint64(r.Remaining()) {
		return nil, false
	}
	result := make([]StationURL, 0, int(count))
	for i := uint32(0); i < count; i++ {
		var u StationURL
		if u.UnmarshalNEX(r) != nil {
			return nil, false
		}
		result = append(result, u)
	}
	return result, true
}

// encodeConnectionDataList encodes the standard boolean and connection list response.
func encodeConnectionDataList(s *Session, found bool, values []ConnectionData) ([]byte, uint32) {
	w := newSessionWriter(s)
	w.Bool(found)
	w.Uint32(uint32(len(values)))
	for _, v := range values {
		if v.MarshalNEX(w) != nil {
			return nil, uint32(ErrCoreInvalidArgument)
		}
	}
	b, e := w.Bytes()
	if e != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return b, 0
}

// encodeStationResult encodes the standard boolean and StationURL list response.
func encodeStationResult(s *Session, found bool, values []StationURL) ([]byte, uint32) {
	w := newSessionWriter(s)
	w.Bool(found)
	w.Uint32(uint32(len(values)))
	for _, v := range values {
		if v.MarshalNEX(w) != nil {
			return nil, uint32(ErrCoreInvalidArgument)
		}
	}
	b, e := w.Bytes()
	if e != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return b, 0
}

// encodeStationList writes a NEX StationURL array using the default profile.
func encodeStationList(values []StationURL) []byte {
	w := NewStreamOut()
	w.Uint32(uint32(len(values)))
	for _, v := range values {
		_ = v.MarshalNEX(w)
	}
	b, _ := w.Bytes()
	return b
}

// SecureConnectionClient calls the Secure Connection protocol.
type SecureConnectionClient struct{ ProtocolClient }

// NewSecureConnectionClient creates a Secure Connection client.
func NewSecureConnectionClient(invoker RMCInvoker) *SecureConnectionClient {
	return &SecureConnectionClient{ProtocolClient: NewProtocolClient(invoker, ProtocolSecureConnection)}
}

// Register registers station URLs and decodes the assigned connection ID and public URL.
func (c *SecureConnectionClient) Register(ctx context.Context, urls []StationURL) (uint32, StationURL, error) {
	return c.register(ctx, SecureConnectionRegister, urls, nil)
}

// RegisterEx registers station URLs with additional application data.
func (c *SecureConnectionClient) RegisterEx(ctx context.Context, urls []StationURL, custom DataHolder) (uint32, StationURL, error) {
	return c.register(ctx, SecureConnectionRegisterEx, urls, &custom)
}
func (c *SecureConnectionClient) register(ctx context.Context, method uint32, urls []StationURL, custom *DataHolder) (uint32, StationURL, error) {
	params := NewStreamOut()
	params.Uint32(uint32(len(urls)))
	for _, u := range urls {
		if err := u.MarshalNEX(params); err != nil {
			return 0, StationURL{}, err
		}
	}
	if custom != nil {
		if err := custom.MarshalNEX(params); err != nil {
			return 0, StationURL{}, err
		}
	}
	body, err := params.Bytes()
	if err != nil {
		return 0, StationURL{}, err
	}
	response, err := c.Call(ctx, method, body)
	if err != nil {
		return 0, StationURL{}, err
	}
	r := NewStreamIn(response)
	cid := r.Uint32()
	var public StationURL
	if err := public.UnmarshalNEX(r); err != nil {
		return 0, StationURL{}, err
	}
	if err := checkMethodPayload(r); err != nil {
		return 0, StationURL{}, err
	}
	return cid, public, nil
}

// TestConnectivity sends the empty connectivity-check request.
func (c *SecureConnectionClient) TestConnectivity(ctx context.Context) error {
	_, err := c.Call(ctx, SecureConnectionTestConnectivity, nil)
	return err
}

// UpdateURLs replaces the station URL list registered for this session.
func (c *SecureConnectionClient) UpdateURLs(ctx context.Context, urls []StationURL) error {
	_, err := c.Call(ctx, SecureConnectionUpdateURLs, encodeStationList(urls))
	return err
}

// RequestConnectionData looks up the connection records for a principal.
func (c *SecureConnectionClient) RequestConnectionData(ctx context.Context, connectionID, principalID uint32) (bool, []ConnectionData, error) {
	params := NewStreamOut()
	params.Uint32(connectionID)
	params.Uint32(principalID)
	data, err := params.Bytes()
	if err != nil {
		return false, nil, err
	}
	response, err := c.Call(ctx, SecureConnectionRequestConnectionData, data)
	if err != nil {
		return false, nil, err
	}
	r := NewStreamIn(response)
	found := r.Bool()
	count := r.Uint32()
	if r.Err() != nil || count > 256 || uint64(count) > uint64(r.Remaining()) {
		return false, nil, ErrCoreInvalidArgument
	}
	values := make([]ConnectionData, 0, count)
	for i := uint32(0); i < count; i++ {
		var value ConnectionData
		if err := value.UnmarshalNEX(r); err != nil {
			return false, nil, err
		}
		values = append(values, value)
	}
	return found, values, checkMethodPayload(r)
}

// RequestURLs looks up the station URLs registered for a principal.
func (c *SecureConnectionClient) RequestURLs(ctx context.Context, connectionID, principalID uint32) (bool, []StationURL, error) {
	params := NewStreamOut()
	params.Uint32(connectionID)
	params.Uint32(principalID)
	data, err := params.Bytes()
	if err != nil {
		return false, nil, err
	}
	response, err := c.Call(ctx, SecureConnectionRequestURLs, data)
	if err != nil {
		return false, nil, err
	}
	r := NewStreamIn(response)
	found := r.Bool()
	count := r.Uint32()
	if r.Err() != nil || count > 256 || uint64(count) > uint64(r.Remaining()) {
		return false, nil, ErrCoreInvalidArgument
	}
	values := make([]StationURL, 0, count)
	for i := uint32(0); i < count; i++ {
		var value StationURL
		if err := value.UnmarshalNEX(r); err != nil {
			return false, nil, err
		}
		values = append(values, value)
	}
	return found, values, checkMethodPayload(r)
}

// ReplaceURL substitutes an old registered URL with a new one.
func (c *SecureConnectionClient) ReplaceURL(ctx context.Context, oldURL, newURL StationURL) error {
	err := c.CallTyped(ctx, SecureConnectionReplaceURL, func(w *StreamOut) error {
		if err := oldURL.MarshalNEX(w); err != nil {
			return err
		}
		return newURL.MarshalNEX(w)
	}, nil)
	return err
}

// SendReport sends a report ID and its compact binary data to the service.
func (c *SecureConnectionClient) SendReport(ctx context.Context, reportID uint32, reportData []byte) error {
	err := c.CallTyped(ctx, SecureConnectionSendReport, func(w *StreamOut) error { w.Uint32(reportID); w.QBuffer(reportData); return w.Err() }, nil)
	return err
}
