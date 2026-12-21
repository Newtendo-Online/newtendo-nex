package nex

import (
	"context"
	"net"
	"slices"
	"strconv"
)

// SecureConnectionProtocol manages the station URLs advertised on a secure endpoint.
type SecureConnectionProtocol struct {
	PublicStationType         uint8
	IncludePublicAddressAlias bool
}

func (SecureConnectionProtocol) ID() uint16 { return ProtocolSecureConnection }

func (p SecureConnectionProtocol) RegisterEndpoint(e *EndPoint) {
	for method, handler := range map[uint32]MethodHandler{
		SecureMethodRegister:   p.register,
		SecureMethodReplaceURL: p.replace,
		SecureMethodTestConnectivity: func(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
			if len(params) != 0 {
				return nil, uint32(ErrCoreInvalidArgument)
			}
			return nil, 0
		},
	} {
		e.Handle(uint32(p.ID()), method, handler)
	}
}

// Stations returns a copy of the peer's advertised stations.
func (s *Session) Stations() []StationURL {
	s.stationMu.RLock()
	defer s.stationMu.RUnlock()
	stations := make([]StationURL, len(s.stations))
	for i, station := range s.stations {
		stations[i] = station.Clone()
	}
	return stations
}

func (s *Session) identifyStation(station *StationURL) {
	station.Set("PID", strconv.FormatUint(s.PID, 10))
	station.Set("RVCID", strconv.FormatUint(uint64(s.SessionID), 10))
}

func (p SecureConnectionProtocol) register(_ context.Context, s *Session, params []byte) ([]byte, uint32) {
	if s.PID == 0 {
		return nil, uint32(ErrRVNotAuthenticated)
	}
	r := NewReader(params)
	stations, err := readStationURLList(r)
	if err != nil || r.Err() != nil || r.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	local := StationURL{Scheme: "prudp"}
	var public StationURL
	for _, station := range stations {
		addr, _ := station.Get("address")
		ip := net.ParseIP(addr)
		switch {
		case ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()):
			local = station
		case ip != nil && ip.IsGlobalUnicast():
			public = station
		}
	}
	derived := public.Scheme == ""
	if derived {
		host, port, err := net.SplitHostPort(s.RemoteAddr())
		if err != nil {
			return nil, uint32(ErrRVConnectionFailure)
		}
		public = local.Clone()
		public.Set("address", host)
		public.Set("port", port)
	}
	s.identifyStation(&local)
	s.identifyStation(&public)
	stationType := p.PublicStationType
	if stationType == 0 {
		stationType = 3
	}
	public.Set("type", strconv.FormatUint(uint64(stationType), 10))
	if p.IncludePublicAddressAlias {
		alias, _ := local.Get("address")
		if derived {
			alias, _ = public.Get("address")
		}
		if alias != "" {
			public.Set("Pa", alias)
		}
	}
	w := NewWriter()
	w.Result(SuccessResult(ErrCoreUnknown))
	w.Uint32(s.SessionID)
	if err := public.MarshalNEX(w); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	data, err := w.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	s.stationMu.Lock()
	s.stations = []StationURL{local, public}
	s.stationMu.Unlock()
	return data, 0
}

func (p SecureConnectionProtocol) replace(_ context.Context, s *Session, params []byte) ([]byte, uint32) {
	if s.PID == 0 {
		return nil, uint32(ErrRVNotAuthenticated)
	}
	r := NewReader(params)
	var target, replacement StationURL
	if target.UnmarshalNEX(r) != nil || replacement.UnmarshalNEX(r) != nil || r.Err() != nil || r.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	oldAddress, _ := target.Get("address")
	newAddress, _ := replacement.Get("address")
	if newAddress == "" {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	s.identifyStation(&replacement)
	s.stationMu.Lock()
	defer s.stationMu.Unlock()
	s.stations = slices.DeleteFunc(s.stations, func(station StationURL) bool {
		address, _ := station.Get("address")
		return address == newAddress || (oldAddress != "" && address == oldAddress)
	})
	s.stations = append(s.stations, replacement)
	return nil, 0
}
