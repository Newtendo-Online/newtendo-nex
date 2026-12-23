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

// Structure stores the NEX structure revision used by a derived structure.
type Structure struct {
	Version uint8
}

// Data is the empty NEX base structure inherited by data-bearing NEX types.
type Data struct {
	Structure
}

// NewData creates an empty NEX Data base structure.
func NewData() Data {
	return Data{}
}

// MarshalNEX writes the empty Data base structure header when structure headers are enabled.
func (value Data) MarshalNEX(stream *StreamOut) error {
	return marshalNEXStructureRevision(stream, value.Version, func(*StreamOut) error { return nil })
}

// UnmarshalNEX reads the empty Data base structure header when structure headers are enabled.
func (value *Data) UnmarshalNEX(stream *StreamIn) error {
	version, err := unmarshalNEXStructureVersion(stream, func(*StreamIn) error { return nil })
	value.Version = version
	return err
}

// DataHolder stores an NEX structure's runtime type name and encoded fields.
type DataHolder struct {
	TypeName string
	Data     []byte
}

// MarshalNEX writes the runtime name and length-prefixed payload of the holder.
func (holder DataHolder) MarshalNEX(stream *StreamOut) error {
	if uint64(len(holder.Data)) > uint64(^uint32(0))-4 {
		return errors.New("nex: DataHolder payload is too large")
	}
	stream.String(holder.TypeName)
	stream.Uint32(uint32(len(holder.Data)) + 4)
	stream.Buffer(holder.Data)
	return stream.Err()
}

// UnmarshalNEX reads a runtime type name and encoded structure payload.
func (holder *DataHolder) UnmarshalNEX(stream *StreamIn) error {
	holder.TypeName = stream.String()
	declaredLength := stream.Uint32()
	if err := stream.Err(); err != nil {
		return err
	}
	if declaredLength < 4 {
		return errors.New("nex: invalid DataHolder payload length")
	}
	holder.Data = stream.Buffer()
	if err := stream.Err(); err != nil {
		return err
	}
	if uint64(declaredLength) != uint64(len(holder.Data))+4 {
		return errors.New("nex: DataHolder payload length does not match its buffer")
	}
	return nil
}

// ResultRange selects a window of entries from a NEX query result.
type ResultRange struct {
	Offset uint32
	Length uint32
}

// MarshalNEX writes the result offset and requested length to the stream.
func (resultRange ResultRange) MarshalNEX(stream *StreamOut) error {
	if stream.Settings().StructHeader {
		stream.Uint8(0)
		stream.Uint32(8)
	}
	stream.Uint32(resultRange.Offset)
	stream.Uint32(resultRange.Length)
	return stream.Err()
}

// UnmarshalNEX reads the result offset and requested length from the stream.
func (resultRange *ResultRange) UnmarshalNEX(stream *StreamIn) error {
	if stream.Settings().StructHeader {
		stream.Uint8()
		contentLength := stream.Uint32()
		if err := stream.Err(); err != nil {
			return err
		}
		if contentLength < 8 {
			return fmt.Errorf("nex: ResultRange content is too short: %d bytes", contentLength)
		}
		content := stream.take(int(contentLength))
		if err := stream.Err(); err != nil {
			return err
		}
		fields := NewStreamIn(content)
		resultRange.Offset = fields.Uint32()
		resultRange.Length = fields.Uint32()
		return fields.Err()
	}
	resultRange.Offset = stream.Uint32()
	resultRange.Length = stream.Uint32()
	return stream.Err()
}

// IsError reports whether the result code represents a NEX error.
func (r Result) IsError() bool {
	return uint32(r)&0x80000000 != 0
}

// DateTime is the packed calendar value used by NEX.
type DateTime uint64

// DateTimeFromTime converts a time value to the packed NEX DateTime format.
func DateTimeFromTime(t time.Time) DateTime {
	t = t.UTC()
	return DateTime(uint64(t.Year())<<26 | uint64(t.Month())<<22 | uint64(t.Day())<<17 | uint64(t.Hour())<<12 | uint64(t.Minute())<<6 | uint64(t.Second()))
}

// Time converts the packed NEX DateTime value to a UTC time value.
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

// RVConnectionData describes regular and special RendezVous connection endpoints.
type RVConnectionData struct {
	StationURL        StationURL
	SpecialProtocols  []uint8
	SpecialStationURL StationURL
	CurrentUTC        DateTime
}

// MarshalNEX encodes the connection URLs, special protocol IDs, and NEX 4 timestamp.
func (value RVConnectionData) MarshalNEX(stream *StreamOut) error {
	revision := uint8(0)
	if stream.Settings().NEXVersion >= 40000 {
		revision = 1
	}
	return marshalNEXStructureRevision(stream, revision, func(fields *StreamOut) error {
		if err := value.StationURL.MarshalNEX(fields); err != nil {
			return err
		}
		fields.Uint32(uint32(len(value.SpecialProtocols)))
		for _, protocol := range value.SpecialProtocols {
			fields.Uint8(protocol)
		}
		if err := value.SpecialStationURL.MarshalNEX(fields); err != nil {
			return err
		}
		if fields.Settings().NEXVersion >= 40000 {
			fields.Uint64(uint64(value.CurrentUTC))
		}
		return fields.Err()
	})
}

// UnmarshalNEX decodes both StationURLs, special protocol IDs, and an optional timestamp.
func (value *RVConnectionData) UnmarshalNEX(stream *StreamIn) error {
	return unmarshalNEXStructure(stream, func(fields *StreamIn) error {
		if err := value.StationURL.UnmarshalNEX(fields); err != nil {
			return err
		}
		count := fields.Uint32()
		if count > 256 || count > uint32(fields.Remaining()) {
			return errors.New("nex: invalid RVConnectionData protocol count")
		}
		value.SpecialProtocols = make([]uint8, int(count))
		for i := range value.SpecialProtocols {
			value.SpecialProtocols[i] = fields.Uint8()
		}
		if err := value.SpecialStationURL.UnmarshalNEX(fields); err != nil {
			return err
		}
		if fields.Settings().NEXVersion >= 40000 && fields.Remaining() >= 8 {
			value.CurrentUTC = DateTime(fields.Uint64())
		}
		return fields.Err()
	})
}

// marshalNEXStructure writes fields with a version and content-size header when enabled.
func marshalNEXStructure(stream *StreamOut, encode func(*StreamOut) error) error {
	return marshalNEXStructureRevision(stream, 0, encode)
}

// marshalNEXStructureRevision writes fields with the selected NEX structure version.
func marshalNEXStructureRevision(stream *StreamOut, revision uint8, encode func(*StreamOut) error) error {
	fields, err := NewStreamOutWithSettings(stream.Settings())
	if err != nil {
		return err
	}
	if err := encode(fields); err != nil {
		return err
	}
	body, err := fields.Bytes()
	if err != nil {
		return err
	}
	if stream.Settings().StructHeader {
		stream.Uint8(revision)
		stream.Uint32(uint32(len(body)))
	}
	stream.data = append(stream.data, body...)
	return stream.Err()
}

// unmarshalNEXStructure reads a bounded NEX structure and rejects leftover fields.
func unmarshalNEXStructure(stream *StreamIn, decode func(*StreamIn) error) error {
	_, err := unmarshalNEXStructureVersion(stream, decode)
	return err
}

// unmarshalNEXStructureVersion reads a bounded NEX structure and returns its revision.
func unmarshalNEXStructureVersion(stream *StreamIn, decode func(*StreamIn) error) (uint8, error) {
	fields := stream
	version := uint8(0)
	if stream.Settings().StructHeader {
		version = stream.Uint8()
		length := stream.Uint32()
		if err := stream.Err(); err != nil {
			return 0, err
		}
		if length > uint32(stream.Remaining()) {
			return 0, errors.New("nex: truncated NEX structure")
		}
		fields = &StreamIn{data: stream.take(int(length)), settings: stream.Settings()}
	}
	if err := decode(fields); err != nil {
		return version, err
	}
	if err := fields.Err(); err != nil {
		return version, err
	}
	if fields.Remaining() != 0 {
		return version, fmt.Errorf("nex: NEX structure has %d trailing bytes", fields.Remaining())
	}
	return version, nil
}

// NewStationURL creates an empty StationURL with the requested scheme.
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

// ParseStationURL parses a NEX StationURL string into its standard and custom fields.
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

// parseURLFields parses semicolon-separated key-value pairs into dst.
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

// String formats the StationURL using its standard and custom fields.
func (s StationURL) String() string {
	return s.formatParams(s.Params) + customSuffix(s.Custom)
}

// formatParams formats the scheme and a sorted set of StationURL parameters.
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

// customSuffix formats custom StationURL parameters with the NEX suffix marker.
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

// Set stores a standard StationURL parameter and returns s for chaining.
func (s *StationURL) Set(key, value string) *StationURL {
	if s.Params == nil {
		s.Params = map[string]string{}
	}
	s.Params[key] = value
	return s
}

// SetCustom stores a custom StationURL parameter and returns s for chaining.
func (s *StationURL) SetCustom(key, value string) *StationURL {
	if s.Custom == nil {
		s.Custom = map[string]string{}
	}
	s.Custom[key] = value
	return s
}

// Get returns a standard StationURL parameter and whether it exists.
func (s StationURL) Get(key string) (string, bool) {
	value, ok := s.Params[key]
	return value, ok
}

// Address returns the StationURL address parameter.
func (s StationURL) Address() string {
	return s.Params["address"]
}

// SetAddress sets the StationURL address parameter and returns s for chaining.
func (s *StationURL) SetAddress(address string) *StationURL {
	return s.Set("address", address)
}

// SetPort sets the StationURL port parameter and returns s for chaining.
func (s *StationURL) SetPort(port uint16) *StationURL {
	return s.Set("port", strconv.Itoa(int(port)))
}

// Port parses and returns the StationURL port parameter.
func (s StationURL) Port() (uint16, error) {
	v, ok := s.Params["port"]
	if !ok {
		return 0, errors.New("nex: StationURL port is missing")
	}
	n, err := strconv.ParseUint(v, 10, 16)
	return uint16(n), err
}

// SetStreamType sets the StationURL stream type parameter and returns s for chaining.
func (s *StationURL) SetStreamType(streamType uint8) *StationURL {
	return s.Set("stream", strconv.Itoa(int(streamType)))
}

// SetStreamID sets the StationURL stream ID parameter and returns s for chaining.
func (s *StationURL) SetStreamID(streamID uint8) *StationURL {
	return s.Set("sid", strconv.Itoa(int(streamID)))
}

// SetPrincipalID sets the StationURL principal ID parameter and returns s for chaining.
func (s *StationURL) SetPrincipalID(pid PID) *StationURL {
	return s.Set("PID", strconv.FormatUint(uint64(pid), 10))
}

// SetNodeID sets the StationURL node ID parameter and returns s for chaining.
func (s *StationURL) SetNodeID(nodeID uint16) *StationURL {
	return s.Set("NodeID", strconv.Itoa(int(nodeID)))
}

// SetRVConnectionID sets the StationURL RV connection ID and returns s for chaining.
func (s *StationURL) SetRVConnectionID(connectionID uint32) *StationURL {
	return s.Set("RVCID", strconv.FormatUint(uint64(connectionID), 10))
}

// SetProbeRequestID sets the StationURL probe request ID and returns s for chaining.
func (s *StationURL) SetProbeRequestID(probeID uint32) *StationURL {
	return s.Set("PRID", strconv.FormatUint(uint64(probeID), 10))
}

// MarshalNEX encodes the StationURL as a NEX string using w.
func (s StationURL) MarshalNEX(w *StreamOut) error {
	w.String(s.String())
	return w.Err()
}

// UnmarshalNEX decodes a StationURL from a NEX string using r.
func (s *StationURL) UnmarshalNEX(r *StreamIn) error {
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
