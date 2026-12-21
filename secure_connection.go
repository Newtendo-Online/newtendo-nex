package nex

import "context"

const (
	SecureRegister              uint32 = 0x01
	SecureRequestConnectionData uint32 = 0x02
	SecureRequestURLs           uint32 = 0x03
	SecureRegisterEx            uint32 = 0x04
	SecureTestConnectivity      uint32 = 0x05
	SecureUpdateURLs            uint32 = 0x06
	SecureReplaceURL            uint32 = 0x07
	SecureSendReport            uint32 = 0x08
)

type SecureConnectionProtocol struct{}

func (*SecureConnectionProtocol) ID() uint16 { return ProtocolSecureConnection }

func (p *SecureConnectionProtocol) Register(endpoint *Endpoint) {
	endpoint.Handle(ProtocolSecureConnection, SecureRegister, p.register)
	endpoint.Handle(ProtocolSecureConnection, SecureUpdateURLs, p.updateURLs)
	endpoint.Handle(ProtocolSecureConnection, SecureTestConnectivity, func(_ *Session, params []byte) ([]byte, uint32) {
		if len(params) != 0 {
			return nil, uint32(ErrCoreInvalidArgument)
		}
		return nil, 0
	})
}

func (p *SecureConnectionProtocol) register(session *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	count := reader.Uint32()
	if count > 32 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	stations := make([]StationURL, 0, count)
	for i := uint32(0); i < count; i++ {
		var station StationURL
		if err := station.UnmarshalNEX(reader); err != nil {
			return nil, uint32(ErrCoreInvalidArgument)
		}
		stations = append(stations, station)
	}
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	for i := range stations {
		stations[i].SetPrincipalID(session.PID)
		stations[i].SetRVConnectionID(session.ID)
	}
	session.stationMu.Lock()
	session.stations = stations
	session.stationMu.Unlock()
	writer := NewWriter()
	writer.Result(0)
	writer.Uint32(session.ID)
	public := StationURL{Scheme: "prudp", Params: map[string]string{"address": session.RemoteAddr()}, Custom: map[string]string{}}
	if len(stations) != 0 {
		public = stations[0]
	}
	if err := public.MarshalNEX(writer); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	response, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return response, 0
}

func (p *SecureConnectionProtocol) updateURLs(session *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	count := reader.Uint32()
	if count > 32 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	stations := make([]StationURL, 0, count)
	for i := uint32(0); i < count; i++ {
		var station StationURL
		if err := station.UnmarshalNEX(reader); err != nil {
			return nil, uint32(ErrCoreInvalidArgument)
		}
		stations = append(stations, station)
	}
	if checkMethodPayload(reader) != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	session.stationMu.Lock()
	session.stations = stations
	session.stationMu.Unlock()
	return nil, 0
}

func (s *Session) Stations() []StationURL {
	s.stationMu.RLock()
	defer s.stationMu.RUnlock()
	copyOfStations := make([]StationURL, len(s.stations))
	copy(copyOfStations, s.stations)
	return copyOfStations
}

type SecureConnectionClient struct{ ProtocolClient }

func NewSecureConnectionClient(invoker RMCInvoker) *SecureConnectionClient {
	return &SecureConnectionClient{ProtocolClient: NewProtocolClient(invoker, ProtocolSecureConnection)}
}

func (c *SecureConnectionClient) Register(ctx context.Context, stations []StationURL) (uint32, StationURL, error) {
	var id uint32
	var public StationURL
	err := c.CallTyped(ctx, SecureRegister, encodeStationList(stations), func(r *Reader) error {
		if result := r.Result(); result.IsError() {
			return NEXError(result)
		}
		id = r.Uint32()
		return public.UnmarshalNEX(r)
	})
	return id, public, err
}

func (c *SecureConnectionClient) UpdateURLs(ctx context.Context, stations []StationURL) error {
	return c.CallTyped(ctx, SecureUpdateURLs, encodeStationList(stations), nil)
}

func encodeStationList(stations []StationURL) func(*Writer) error {
	return func(w *Writer) error {
		w.Uint32(uint32(len(stations)))
		for _, station := range stations {
			if err := station.MarshalNEX(w); err != nil {
				return err
			}
		}
		return w.Err()
	}
}
