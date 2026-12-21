package nex

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type PID uint64
type Result uint32
type Buffer []byte
type QBuffer []byte

func (r Result) IsError() bool {
	return uint32(r)&0x80000000 != 0
}

// DateTime is the packed calendar value used by NEX.
type DateTime uint64

func DateTimeFromTime(t time.Time) DateTime {
	t = t.UTC()
	return DateTime(uint64(t.Year())<<26 | uint64(t.Month())<<22 | uint64(t.Day())<<17 | uint64(t.Hour())<<12 | uint64(t.Minute())<<6 | uint64(t.Second()))
}

func (d DateTime) Time() time.Time {
	v := uint64(d)
	return time.Date(int(v>>26), time.Month((v>>22)&15), int((v>>17)&31), int((v>>12)&31), int((v>>6)&63), int(v&63), 0, time.UTC)
}

// StationURL stores standard NEX station fields and optional game extensions.
type StationURL struct {
	Scheme string
	Params map[string]string
	Custom map[string]string
}

func NewStationURL(scheme string) *StationURL {
	if scheme == "" {
		scheme = "prudp"
	}
	return &StationURL{
		Scheme: strings.TrimSuffix(strings.ToLower(scheme), ":/"),
		Params: make(map[string]string),
		Custom: make(map[string]string),
	}
}

func ParseStationURL(raw string) (StationURL, error) {
	scheme, rest, ok := strings.Cut(raw, ":/")
	if !ok || scheme == "" {
		return StationURL{}, errors.New("nex: invalid StationURL scheme")
	}
	station := *NewStationURL(scheme)
	standard, custom, hasCustom := strings.Cut(rest, "#")
	if err := parseURLFields(station.Params, standard); err != nil {
		return StationURL{}, err
	}
	if hasCustom {
		if err := parseURLFields(station.Custom, custom); err != nil {
			return StationURL{}, err
		}
	}
	return station, nil
}

func parseURLFields(dst map[string]string, raw string) error {
	if raw == "" {
		return nil
	}
	for _, field := range strings.Split(raw, ";") {
		key, value, ok := strings.Cut(field, "=")
		if !ok || key == "" {
			return fmt.Errorf("nex: invalid StationURL field %q", field)
		}
		dst[key] = value
	}
	return nil
}

func (s StationURL) String() string {
	return s.formatParams(s.Params) + customSuffix(s.Custom)
}

func (s StationURL) formatParams(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(s.Scheme)
	b.WriteString(":/")
	for i, key := range keys {
		if i != 0 {
			b.WriteByte(';')
		}
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(params[key])
	}
	return b.String()
}

func customSuffix(params map[string]string) string {
	if len(params) == 0 {
		return ""
	}
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('#')
	for i, key := range keys {
		if i != 0 {
			b.WriteByte(';')
		}
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(params[key])
	}
	return b.String()
}

func (s *StationURL) Set(key, value string) *StationURL {
	if s.Params == nil {
		s.Params = map[string]string{}
	}
	s.Params[key] = value
	return s
}
func (s *StationURL) SetCustom(key, value string) *StationURL {
	if s.Custom == nil {
		s.Custom = map[string]string{}
	}
	s.Custom[key] = value
	return s
}

func (s StationURL) Get(key string) (string, bool) {
	value, ok := s.Params[key]
	return value, ok
}

func (s StationURL) Address() string {
	return s.Params["address"]
}

func (s *StationURL) SetAddress(address string) *StationURL {
	return s.Set("address", address)
}

func (s *StationURL) SetPort(port uint16) *StationURL {
	return s.Set("port", strconv.Itoa(int(port)))
}

func (s StationURL) Port() (uint16, error) {
	v, ok := s.Params["port"]
	if !ok {
		return 0, errors.New("nex: StationURL port is missing")
	}
	n, err := strconv.ParseUint(v, 10, 16)
	return uint16(n), err
}
func (s *StationURL) SetStreamType(streamType uint8) *StationURL {
	return s.Set("stream", strconv.Itoa(int(streamType)))
}

func (s *StationURL) SetStreamID(streamID uint8) *StationURL {
	return s.Set("sid", strconv.Itoa(int(streamID)))
}

func (s *StationURL) SetPrincipalID(pid PID) *StationURL {
	return s.Set("PID", strconv.FormatUint(uint64(pid), 10))
}

func (s *StationURL) SetNodeID(nodeID uint16) *StationURL {
	return s.Set("NodeID", strconv.Itoa(int(nodeID)))
}

func (s *StationURL) SetRVConnectionID(connectionID uint32) *StationURL {
	return s.Set("RVCID", strconv.FormatUint(uint64(connectionID), 10))
}

func (s *StationURL) SetProbeRequestID(probeID uint32) *StationURL {
	return s.Set("PRID", strconv.FormatUint(uint64(probeID), 10))
}

func (s StationURL) MarshalNEX(w *Writer) error {
	w.String(s.String())
	return w.Err()
}

func (s *StationURL) UnmarshalNEX(r *Reader) error {
	raw := r.String()
	if err := r.Err(); err != nil {
		return err
	}
	parsed, err := ParseStationURL(raw)
	if err == nil {
		*s = parsed
	}
	return err
}
