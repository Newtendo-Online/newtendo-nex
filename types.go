package nex

import (
	"errors"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PID is a Nintendo Switch NEX principal identifier.
type PID uint64

// Result is an NEX result code. The high bit marks an error.
type Result uint32

// SuccessResult removes the wire error flag from code.
func SuccessResult(code NEXError) Result { return Result(uint32(code) & 0x7fffffff) }

// ErrorResult sets the wire error flag on code.
func ErrorResult(code NEXError) Result { return Result(uint32(code) | 0x80000000) }

// IsError reports whether the result code has its error bit set.
func (result Result) IsError() bool { return uint32(result)&0x80000000 != 0 }

// IsSuccess reports whether the NEX result is not marked as an error.
func (result Result) IsSuccess() bool { return !result.IsError() }

// Name returns the registered symbolic error name, or "success" / "unknown error".
func (result Result) Name() string {
	if result.IsSuccess() {
		return "success"
	}
	if name, ok := errorNames[NEXError(uint32(result)&0x7fffffff|0x80000000)]; ok {
		return name
	}
	return "unknown error"
}

// Error implements error for failed NEX results.
func (result Result) Error() string {
	return fmt.Sprintf("%s (0x%08X)", result.Name(), uint32(result))
}

// Buffer is the uint32-sized NEX byte buffer.
type Buffer []byte

// QBuffer is the uint16-sized NEX byte buffer.
type QBuffer []byte

// DateTime stores NEX's packed year/month/day/hour/minute/second value.
type DateTime uint64

// DateTimeFromTime packs a UTC timestamp into the NEX DateTime bit layout.
func DateTimeFromTime(value time.Time) DateTime {
	value = value.UTC()
	packed := uint64(value.Year())<<26 |
		uint64(value.Month())<<22 |
		uint64(value.Day())<<17 |
		uint64(value.Hour())<<12 |
		uint64(value.Minute())<<6 |
		uint64(value.Second())
	return DateTime(packed)
}

// Time unpacks the DateTime value as UTC.
func (value DateTime) Time() time.Time {
	packed := uint64(value)
	return time.Date(
		int(packed>>26),
		time.Month((packed>>22)&0x0f),
		int((packed>>17)&0x1f),
		int((packed>>12)&0x1f),
		int((packed>>6)&0x3f),
		int(packed&0x3f),
		0,
		time.UTC,
	)
}

// DateTimeNever is the NEX sentinel for a timestamp that never expires.
const DateTimeNever DateTime = 0

// DateTimeFuture returns the maximum timestamp representable by NEX DateTime.
func DateTimeFuture() DateTime {
	return DateTimeFromTime(time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC))
}

// DateTimeNow returns the current UTC time encoded as an NEX DateTime.
func DateTimeNow() DateTime { return DateTimeFromTime(time.Now()) }

// MakeDateTime packs the individual UTC calendar fields into an NEX DateTime.
func MakeDateTime(year int, month time.Month, day, hour, minute, second int) DateTime {
	return DateTimeFromTime(time.Date(year, month, day, hour, minute, second, 0, time.UTC))
}

// Structure stores a versioned structure's opaque field stream.
type Structure struct {
	Version uint8
	Fields  []byte
}

// StructureCodec is implemented by application-defined NEX structures.
// MaxVersion selects the newest revision supported by the selected settings.
type StructureCodec interface {
	MaxVersion(Settings) uint8
	SaveNEX(*Writer, uint8) error
	LoadNEX(*Reader, uint8) error
}

// EncodeStructure writes a versioned structure body when enabled by settings.
func EncodeStructure(writer *Writer, structure StructureCodec) error {
	if structure == nil {
		return errors.New("nex: cannot encode a nil structure")
	}
	version := structure.MaxVersion(writer.settings)
	if !writer.settings.StructHeader {
		version = 0
		return structure.SaveNEX(writer, version)
	}
	body := &Writer{settings: writer.settings}
	if err := structure.SaveNEX(body, version); err != nil {
		return err
	}
	data, err := body.Bytes()
	if err != nil {
		return err
	}
	writer.Uint8(version)
	writer.Buffer(data)
	return writer.Err()
}

// DecodeStructure reads a structure using its own bounded body stream.
func DecodeStructure(reader *Reader, structure StructureCodec) error {
	if structure == nil {
		return errors.New("nex: cannot decode into a nil structure")
	}
	if !reader.settings.StructHeader {
		return structure.LoadNEX(reader, 0)
	}
	version := reader.Uint8()
	body, err := NewReaderWithSettings(reader.Buffer(), reader.settings)
	if err != nil {
		return err
	}
	if err := structure.LoadNEX(body, version); err != nil {
		return err
	}
	if err := body.Err(); err != nil {
		return err
	}
	if body.Remaining() != 0 {
		return fmt.Errorf("nex: structure decoder left %d bytes unread", body.Remaining())
	}
	return reader.Err()
}

// ResultRange limits a result query to an offset and number of entries.
type ResultRange struct {
	Offset uint32
	Size   uint32
}

// StationURL stores a NEX StationURL scheme and its semicolon-separated fields.
type StationURL struct {
	Scheme       string
	Params       map[string]string
	CustomParams map[string]string
}

const (
	StationURLFlagBehindNAT uint8 = 1 << iota
	StationURLFlagPublic
)

type NATMappingProperties uint8

const (
	NATMappingUnknown NATMappingProperties = iota
	NATMappingEndpointIndependent
	NATMappingEndpointDependent
)

type NATFilteringProperties uint8

const (
	NATFilteringUnknown NATFilteringProperties = iota
	NATFilteringPortIndependent
	NATFilteringPortDependent
)

// NewStationURL creates an editable StationURL. Pass "prudp" for the usual
// Switch transport; an empty scheme also defaults to "prudp".
func NewStationURL(scheme string) *StationURL {
	if scheme == "" {
		scheme = "prudp"
	}
	return &StationURL{
		Scheme:       strings.ToLower(strings.TrimSuffix(scheme, ":/")),
		Params:       make(map[string]string),
		CustomParams: make(map[string]string),
	}
}

// NewStationURLFromString parses a serialized StationURL and reports malformed
// input instead of silently constructing a partial value.
func NewStationURLFromString(value string) (*StationURL, error) {
	station, err := ParseStationURL(value)
	if err != nil {
		return nil, err
	}
	return &station, nil
}

// ParseStationURL parses strings such as prudps:/stream=10;sid=1;port=60091.
func ParseStationURL(value string) (StationURL, error) {
	separator := strings.IndexByte(value, ':')
	if separator <= 0 {
		return StationURL{}, errors.New("nex: StationURL is missing its scheme")
	}

	station := StationURL{
		Scheme:       strings.ToLower(value[:separator]),
		Params:       make(map[string]string),
		CustomParams: make(map[string]string),
	}
	parameters := strings.TrimLeft(value[separator+1:], "/")
	if parameters == "" {
		return station, nil
	}
	standard, custom, hasCustom := strings.Cut(parameters, "#")
	if err := parseStationURLParams(station.Params, standard); err != nil {
		return StationURL{}, err
	}
	if hasCustom {
		if err := parseStationURLParams(station.CustomParams, custom); err != nil {
			return StationURL{}, err
		}
	}
	return station, nil
}

func parseStationURLParams(target map[string]string, parameters string) error {
	if parameters == "" {
		return nil
	}
	for _, pair := range strings.Split(parameters, ";") {
		key, parameter, found := strings.Cut(pair, "=")
		if !found || key == "" {
			return fmt.Errorf("nex: invalid StationURL field %q", pair)
		}
		target[key] = parameter
	}
	return nil
}

// String serializes StationURL fields in sorted key order.
func (station StationURL) String() string {
	keys := make([]string, 0, len(station.Params))
	for key := range station.Params {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	var result strings.Builder
	result.WriteString(station.Scheme)
	result.WriteString(":/")
	for index, key := range keys {
		if index > 0 {
			result.WriteByte(';')
		}
		result.WriteString(key)
		result.WriteByte('=')
		result.WriteString(station.Params[key])
	}
	if len(station.CustomParams) != 0 {
		customKeys := make([]string, 0, len(station.CustomParams))
		for key := range station.CustomParams {
			customKeys = append(customKeys, key)
		}
		sort.Strings(customKeys)
		result.WriteByte('#')
		for index, key := range customKeys {
			if index > 0 {
				result.WriteByte(';')
			}
			result.WriteString(key)
			result.WriteByte('=')
			result.WriteString(station.CustomParams[key])
		}
	}
	return result.String()
}

// EncodeToString is an explicit alias for String when formatting a station for
// configuration or logs.
func (station StationURL) EncodeToString() string { return station.String() }

// FromString replaces the station contents after parsing a NEX StationURL.
func (station *StationURL) FromString(value string) error {
	parsed, err := ParseStationURL(value)
	if err != nil {
		return err
	}
	*station = parsed
	return nil
}

// SetURL parses and replaces the StationURL from its wire-format string.
func (station *StationURL) SetURL(value string) error { return station.FromString(value) }

// URL returns the StationURL in its wire representation.
func (station StationURL) URL() string { return station.String() }

// Get returns a StationURL parameter.
func (station StationURL) Get(key string) (string, bool) {
	value, ok := station.Params[key]
	return value, ok
}

// Set updates a StationURL parameter and returns the station for method chaining.
func (station *StationURL) Set(key, value string) *StationURL {
	if station == nil {
		return nil
	}
	if station.Params == nil {
		station.Params = make(map[string]string)
	}
	station.Params[key] = value
	return station
}

// SetCustom adds an application-specific StationURL parameter after '#'.
func (station *StationURL) SetCustom(key, value string) *StationURL {
	if station == nil {
		return nil
	}
	if station.CustomParams == nil {
		station.CustomParams = make(map[string]string)
	}
	station.CustomParams[key] = value
	return station
}

// GetCustom returns an application-specific StationURL parameter.
func (station StationURL) GetCustom(key string) (string, bool) {
	value, ok := station.CustomParams[key]
	return value, ok
}

// SetInt stores an integer parameter as decimal text.
func (station *StationURL) SetInt(key string, value int64) *StationURL {
	return station.Set(key, strconv.FormatInt(value, 10))
}

// SetUint stores an unsigned integer parameter as decimal text.
func (station *StationURL) SetUint(key string, value uint64) *StationURL {
	return station.Set(key, strconv.FormatUint(value, 10))
}

// SetAddress sets the StationURL address.
func (station *StationURL) SetAddress(address string) *StationURL {
	return station.Set("address", address)
}

// AddressValue returns the address parameter, or an empty string when absent.
func (station StationURL) AddressValue() string { return station.Params["address"] }

// SetPort sets the StationURL port.
func (station *StationURL) SetPort(port uint16) *StationURL {
	return station.SetInt("port", int64(port))
}

// SetStream sets the Switch stream parameter.
func (station *StationURL) SetStream(stream uint8) *StationURL {
	return station.SetInt("stream", int64(stream))
}

// SetSID sets the StationURL station ID.
func (station *StationURL) SetSID(id uint32) *StationURL {
	return station.SetUint("sid", uint64(id))
}

// SetScheme changes the station transport scheme.
func (station *StationURL) SetScheme(scheme string) *StationURL {
	if station != nil {
		station.Scheme = strings.ToLower(strings.TrimSuffix(scheme, ":/"))
	}
	return station
}

// StreamType returns the NEX stream type parameter.
func (station StationURL) StreamType() (uint8, bool) { return station.uint8Param("stream") }

// StreamID returns the PRUDP stream ID parameter.
func (station StationURL) StreamID() (uint8, bool) { return station.uint8Param("sid") }

// SetStreamType sets the NEX stream type parameter.
func (station *StationURL) SetStreamType(streamType uint8) *StationURL {
	return station.SetInt("stream", int64(streamType))
}

// SetNodeID sets the Switch node ID.
func (station *StationURL) SetNodeID(nodeID uint16) *StationURL {
	return station.SetInt("NodeID", int64(nodeID))
}

// NodeID returns the Switch node ID and whether it was present.
func (station StationURL) NodeID() (uint16, bool) { return station.uint16Param("NodeID") }

// SetConnectionID sets the StationURL CID.
func (station *StationURL) SetConnectionID(id uint32) *StationURL {
	return station.SetUint("CID", uint64(id))
}

// ConnectionID returns CID and whether it was present.
func (station StationURL) ConnectionID() (uint32, bool) { return station.uint32Param("CID") }

// SetCID is a short alias for SetConnectionID.
func (station *StationURL) SetCID(id uint32) *StationURL { return station.SetConnectionID(id) }

// CID returns the StationURL CID and whether it was present.
func (station StationURL) CID() (uint32, bool) { return station.ConnectionID() }

// SetProbeRequestID sets PRID.
func (station *StationURL) SetProbeRequestID(id uint32) *StationURL {
	return station.SetUint("PRID", uint64(id))
}

// SetPRID is a short alias for SetProbeRequestID.
func (station *StationURL) SetPRID(id uint32) *StationURL { return station.SetProbeRequestID(id) }

// ProbeRequestID returns PRID and whether it was present.
func (station StationURL) ProbeRequestID() (uint32, bool) { return station.uint32Param("PRID") }

// PRID returns the probe request ID and whether it was present.
func (station StationURL) PRID() (uint32, bool) { return station.ProbeRequestID() }

// SetFastProbeResponse enables or disables fast probe responses.
func (station *StationURL) SetFastProbeResponse(enabled bool) *StationURL {
	return station.SetBoolParam("fastproberesponse", enabled)
}

// IsFastProbeResponseEnabled reports whether fast probe response is enabled.
func (station StationURL) IsFastProbeResponseEnabled() bool {
	return station.boolParam("fastproberesponse")
}

// SetNATMapping stores the client's NAT mapping classification.
func (station *StationURL) SetNATMapping(mapping NATMappingProperties) *StationURL {
	return station.SetUint("natm", uint64(mapping))
}

// SetNatm stores the numeric natm value.
func (station *StationURL) SetNatm(value uint32) *StationURL {
	return station.SetUint("natm", uint64(value))
}

// Natm returns natm, or zero when absent or malformed.
func (station StationURL) Natm() uint32 { value, _ := station.uint32Param("natm"); return value }

// NATMapping returns the NAT mapping classification and presence flag.
func (station StationURL) NATMapping() (NATMappingProperties, bool) {
	value, ok := station.uint8Param("natm")
	return NATMappingProperties(value), ok
}

// SetNATFiltering stores the client's NAT filtering classification.
func (station *StationURL) SetNATFiltering(filtering NATFilteringProperties) *StationURL {
	return station.SetUint("natf", uint64(filtering))
}

// SetNatf stores the numeric natf value.
func (station *StationURL) SetNatf(value uint32) *StationURL {
	return station.SetUint("natf", uint64(value))
}

// Natf returns natf, or zero when absent or malformed.
func (station StationURL) Natf() uint32 { value, _ := station.uint32Param("natf"); return value }

// NATFiltering returns the NAT filtering classification and presence flag.
func (station StationURL) NATFiltering() (NATFilteringProperties, bool) {
	value, ok := station.uint8Param("natf")
	return NATFilteringProperties(value), ok
}

// SetProbeRequestInitiation toggles the probeinit parameter.
func (station *StationURL) SetProbeRequestInitiation(enabled bool) *StationURL {
	return station.SetBoolParam("probeinit", enabled)
}

// IsProbeRequestInitiationEnabled reports whether probe initiation is enabled.
func (station StationURL) IsProbeRequestInitiationEnabled() bool {
	return station.boolParam("probeinit")
}

// SetUPnPSupport toggles UPnP support.
func (station *StationURL) SetUPnPSupport(supported bool) *StationURL {
	return station.SetBoolParam("upnp", supported)
}

// SetUpnp stores the numeric upnp support value.
func (station *StationURL) SetUpnp(value uint32) *StationURL {
	return station.SetUint("upnp", uint64(value))
}

// Upnp returns upnp, or zero when absent or malformed.
func (station StationURL) Upnp() uint32 { value, _ := station.uint32Param("upnp"); return value }

// IsUPnPSupported reports whether UPnP is supported.
func (station StationURL) IsUPnPSupported() bool { return station.boolParam("upnp") }

// SetNATPMPSupport toggles NAT-PMP support.
func (station *StationURL) SetNATPMPSupport(supported bool) *StationURL {
	return station.SetBoolParam("pmp", supported)
}

// SetPmp stores the numeric pmp support value.
func (station *StationURL) SetPmp(value uint32) *StationURL {
	return station.SetUint("pmp", uint64(value))
}

// Pmp returns pmp, or zero when absent or malformed.
func (station StationURL) Pmp() uint32 { value, _ := station.uint32Param("pmp"); return value }

// IsNATPMPSupported reports whether NAT-PMP is supported.
func (station StationURL) IsNATPMPSupported() bool { return station.boolParam("pmp") }

// SetPlatformType sets the Switch platform type parameter (Pl).
func (station *StationURL) SetPlatformType(platformType uint8) *StationURL {
	return station.SetInt("Pl", int64(platformType))
}

// SetPL is an alias for SetPlatformType.
func (station *StationURL) SetPL(platformType uint32) *StationURL {
	return station.SetUint("Pl", uint64(platformType))
}

// PL returns Pl, or zero when absent or malformed.
func (station StationURL) PL() uint32 { value, _ := station.uint32Param("Pl"); return value }

// PlatformType returns Pl and whether it was present.
func (station StationURL) PlatformType() (uint8, bool) { return station.uint8Param("Pl") }

// SetTransportProtocolType sets the Switch transport protocol type (Tpt).
func (station *StationURL) SetTransportProtocolType(protocolType uint8) *StationURL {
	return station.SetInt("Tpt", int64(protocolType))
}

// SetTPT is an alias for SetTransportProtocolType.
func (station *StationURL) SetTPT(protocolType uint32) *StationURL {
	return station.SetUint("Tpt", uint64(protocolType))
}

// TransportProtocolType returns Tpt and whether it was present.
func (station StationURL) TransportProtocolType() (uint8, bool) { return station.uint8Param("Tpt") }

// TPT returns Tpt, or zero when absent or malformed.
func (station StationURL) TPT() uint32 { value, _ := station.uint32Param("Tpt"); return value }

// SetURI sets the Switch Uri field.
func (station *StationURL) SetURI(uri string) *StationURL { return station.Set("Uri", uri) }

// URI returns Uri and whether it was present.
func (station StationURL) URI() (string, bool) { return station.Get("Uri") }

// SetRelayServerAddress sets Rsa.
func (station *StationURL) SetRelayServerAddress(address string) *StationURL {
	return station.Set("Rsa", address)
}

// RelayServerAddress returns Rsa and whether it was present.
func (station StationURL) RelayServerAddress() (string, bool) { return station.Get("Rsa") }

// SetRelayServerPort sets Rsp.
func (station *StationURL) SetRelayServerPort(port uint16) *StationURL {
	return station.SetInt("Rsp", int64(port))
}

// RelayServerPort returns Rsp and whether it was present.
func (station StationURL) RelayServerPort() (uint16, bool) { return station.uint16Param("Rsp") }

// SetRelayAddress sets Ra.
func (station *StationURL) SetRelayAddress(address string) *StationURL {
	return station.Set("Ra", address)
}

// RelayAddress returns Ra and whether it was present.
func (station StationURL) RelayAddress() (string, bool) { return station.Get("Ra") }

// SetRelayPort sets Rp.
func (station *StationURL) SetRelayPort(port uint16) *StationURL {
	return station.SetInt("Rp", int64(port))
}

// RelayPort returns Rp and whether it was present.
func (station StationURL) RelayPort() (uint16, bool) { return station.uint16Param("Rp") }

// SetUseRelayServer toggles the R field.
func (station *StationURL) SetUseRelayServer(enabled bool) *StationURL {
	return station.SetBoolParam("R", enabled)
}

// IsRelayServerEnabled reports whether R is enabled.
func (station StationURL) IsRelayServerEnabled() bool { return station.boolParam("R") }

// SetNTRPA sets the Switch NAT traversal requester private address.
func (station *StationURL) SetNTRPA(address string) *StationURL { return station.Set("Ntrpa", address) }

// NTRPA returns Ntrpa and whether it was present.
func (station StationURL) NTRPA() (string, bool) { return station.Get("Ntrpa") }

// SetNTRPP sets the Switch NAT traversal requester private port.
func (station *StationURL) SetNTRPP(port uint16) *StationURL {
	return station.SetInt("Ntrpp", int64(port))
}

// NTRPP returns Ntrpp and whether it was present.
func (station StationURL) NTRPP() (uint16, bool) { return station.uint16Param("Ntrpp") }

// SetPID sets the StationURL principal ID.
func (station *StationURL) SetPID(pid PID) *StationURL {
	return station.SetUint("PID", uint64(pid))
}

// SetPrincipalID is a descriptive alias for SetPID.
func (station *StationURL) SetPrincipalID(pid PID) *StationURL { return station.SetPID(pid) }

// PrincipalID returns the target principal identifier and whether it exists.
func (station StationURL) PrincipalID() (PID, bool) {
	value, ok := station.uintParam("PID")
	return PID(value), ok
}

// SetRVCID sets the rendezvous connection ID used by Switch game services.
func (station *StationURL) SetRVCID(id uint32) *StationURL {
	return station.SetUint("RVCID", uint64(id))
}

// SetRVConnectionID is a descriptive alias for SetRVCID.
func (station *StationURL) SetRVConnectionID(id uint32) *StationURL { return station.SetRVCID(id) }

// RVConnectionID returns RVCID and whether it was present.
func (station StationURL) RVConnectionID() (uint32, bool) { return station.uint32Param("RVCID") }

// RVCID returns the rendezvous connection ID and whether it was present.
func (station StationURL) RVCID() (uint32, bool) { return station.RVConnectionID() }

// SetType sets the StationURL transport flags.
func (station *StationURL) SetType(value uint8) *StationURL {
	return station.SetInt("type", int64(value))
}

// Type returns the StationURL flags and whether the field was present.
func (station StationURL) Type() (uint8, bool) { return station.uint8Param("type") }

// SetPublic toggles the public-address flag while preserving other type bits.
func (station *StationURL) SetPublic(public bool) *StationURL {
	value := uint8(station.intParam("type"))
	if public {
		value |= StationURLFlagPublic
	} else {
		value &^= StationURLFlagPublic
	}
	return station.SetType(value)
}

// SetBehindNAT toggles the behind-NAT flag while preserving other type bits.
func (station *StationURL) SetBehindNAT(behind bool) *StationURL {
	value := uint8(station.intParam("type"))
	if behind {
		value |= StationURLFlagBehindNAT
	} else {
		value &^= StationURLFlagBehindNAT
	}
	return station.SetType(value)
}

// SetLocal clears the public-address flag. It leaves the behind-NAT bit intact.
func (station *StationURL) SetLocal() *StationURL { return station.SetPublic(false) }

// Has reports whether a StationURL parameter is present.
func (station StationURL) Has(key string) bool {
	_, ok := station.Params[key]
	return ok
}

// Remove deletes a StationURL parameter.
func (station *StationURL) Remove(key string) {
	if station != nil {
		delete(station.Params, key)
	}
}

// RemoveCustom deletes an application-specific StationURL parameter.
func (station *StationURL) RemoveCustom(key string) {
	if station != nil {
		delete(station.CustomParams, key)
	}
}

// Port returns the numeric StationURL port when present.
func (station StationURL) Port() (uint16, error) {
	value, ok := station.Params["port"]
	if !ok {
		return 0, errors.New("nex: StationURL has no port")
	}
	port, err := strconv.ParseUint(value, 10, 16)
	return uint16(port), err
}

// SchemeName returns the URL scheme stored by the station.
func (station StationURL) SchemeName() string { return station.Scheme }

// Address returns the address and port parameters in a StationURL.
func (station StationURL) Address() (string, uint16, error) {
	address, ok := station.Params["address"]
	if !ok {
		return "", 0, errors.New("nex: StationURL has no address")
	}
	port, err := station.Port()
	return address, port, err
}

// IsPublic reports the public-address bit in the StationURL type parameter.
func (station StationURL) IsPublic() bool { return station.intParam("type")&2 != 0 }

// IsBehindNAT reports the NAT bit in the StationURL type parameter.
func (station StationURL) IsBehindNAT() bool { return station.intParam("type")&1 != 0 }

// IsLocal reports whether address is a private, loopback or link-local IP.
func (station StationURL) IsLocal() bool {
	ip := net.ParseIP(station.AddressValue())
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}

// IsGlobal reports whether the URL is public and not behind NAT.
func (station StationURL) IsGlobal() bool { return station.IsPublic() && !station.IsBehindNAT() }

func (station StationURL) intParam(key string) int64 {
	value, err := strconv.ParseInt(station.Params[key], 10, 64)
	if err != nil {
		return 0
	}
	return value
}

func (station StationURL) uintParam(key string) (uint64, bool) {
	value, ok := station.Params[key]
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func (station StationURL) uint8Param(key string) (uint8, bool) {
	value, ok := station.uintParam(key)
	if !ok || value > math.MaxUint8 {
		return 0, false
	}
	return uint8(value), true
}

func (station StationURL) uint16Param(key string) (uint16, bool) {
	value, ok := station.uintParam(key)
	if !ok || value > math.MaxUint16 {
		return 0, false
	}
	return uint16(value), true
}

func (station StationURL) uint32Param(key string) (uint32, bool) {
	value, ok := station.uintParam(key)
	if !ok || value > math.MaxUint32 {
		return 0, false
	}
	return uint32(value), true
}

func (station *StationURL) SetBoolParam(key string, enabled bool) *StationURL {
	if enabled {
		return station.Set(key, "1")
	}
	return station.Set(key, "0")
}

func (station StationURL) boolParam(key string) bool { return station.Params[key] == "1" }

// Clone returns an independent copy of the station parameters.
func (station StationURL) Clone() StationURL {
	clone := StationURL{
		Scheme:       station.Scheme,
		Params:       make(map[string]string, len(station.Params)),
		CustomParams: make(map[string]string, len(station.CustomParams)),
	}
	for key, value := range station.Params {
		clone.Params[key] = value
	}
	for key, value := range station.CustomParams {
		clone.CustomParams[key] = value
	}
	return clone
}

// Equals compares the scheme and both standard and custom parameter sets.
func (station StationURL) Equals(other StationURL) bool {
	if station.Scheme != other.Scheme || len(station.Params) != len(other.Params) || len(station.CustomParams) != len(other.CustomParams) {
		return false
	}
	for key, value := range station.Params {
		if other.Params[key] != value {
			return false
		}
	}
	for key, value := range station.CustomParams {
		if other.CustomParams[key] != value {
			return false
		}
	}
	return true
}

// FormatToString returns a readable multi-line debug representation.
func (station StationURL) FormatToString(indentationLevel int) string {
	indent := strings.Repeat("\t", max(0, indentationLevel))
	childIndent := indent + "\t"
	var output strings.Builder
	fmt.Fprintf(&output, "%sStationURL{\n", indent)
	fmt.Fprintf(&output, "%sScheme: %q,\n", childIndent, station.Scheme)
	fmt.Fprintf(&output, "%sURL: %q,\n", childIndent, station.String())
	fmt.Fprintf(&output, "%s}", indent)
	return output.String()
}

// MarshalNEX writes StationURL using the common NEX String representation.
func (station StationURL) MarshalNEX(writer *Writer) error {
	writer.String(station.String())
	return writer.Err()
}

// UnmarshalNEX reads StationURL from a common NEX String.
func (station *StationURL) UnmarshalNEX(reader *Reader) error {
	value := reader.String()
	if err := reader.Err(); err != nil {
		return err
	}
	parsed, err := ParseStationURL(value)
	if err != nil {
		return err
	}
	*station = parsed
	return nil
}

// MarshalNEX writes the version and uint32-sized body of a Structure.
func (structure Structure) MarshalNEX(writer *Writer) error {
	writer.Uint8(structure.Version)
	writer.Buffer(structure.Fields)
	return writer.Err()
}

// UnmarshalNEX reads one versioned Structure body.
func (structure *Structure) UnmarshalNEX(reader *Reader) error {
	structure.Version = reader.Uint8()
	structure.Fields = reader.Buffer()
	return reader.Err()
}

// MarshalNEX writes ResultRange as two uint32 values.
func (result ResultRange) MarshalNEX(writer *Writer) {
	writer.Uint32(result.Offset)
	writer.Uint32(result.Size)
}

// UnmarshalNEX reads ResultRange.
func (result *ResultRange) UnmarshalNEX(reader *Reader) error {
	result.Offset = reader.Uint32()
	result.Size = reader.Uint32()
	return reader.Err()
}

// MarshalNEX writes a Switch PID as uint64.
func (pid PID) MarshalNEX(writer *Writer) { writer.Uint64(uint64(pid)) }

// UnmarshalNEX reads a Switch PID as uint64.
func (pid *PID) UnmarshalNEX(reader *Reader) error {
	*pid = PID(reader.Uint64())
	return reader.Err()
}

// MarshalNEX writes an NEX result code.
func (result Result) MarshalNEX(writer *Writer) { writer.Uint32(uint32(result)) }

// UnmarshalNEX reads an NEX result code.
func (result *Result) UnmarshalNEX(reader *Reader) error {
	*result = Result(reader.Uint32())
	return reader.Err()
}

// MarshalNEX writes a DateTime's packed uint64 value.
func (value DateTime) MarshalNEX(writer *Writer) { writer.Uint64(uint64(value)) }

// UnmarshalNEX reads a packed DateTime.
func (value *DateTime) UnmarshalNEX(reader *Reader) error {
	*value = DateTime(reader.Uint64())
	return reader.Err()
}

// MarshalNEX writes a uint32-sized NEX Buffer.
func (buffer Buffer) MarshalNEX(writer *Writer) error {
	writer.Buffer(buffer)
	return writer.Err()
}

// UnmarshalNEX reads a uint32-sized NEX Buffer.
func (buffer *Buffer) UnmarshalNEX(reader *Reader) error {
	*buffer = Buffer(reader.Buffer())
	return reader.Err()
}

// MarshalNEX writes a uint16-sized NEX qBuffer.
func (buffer QBuffer) MarshalNEX(writer *Writer) error {
	writer.QBuffer(buffer)
	return writer.Err()
}

// UnmarshalNEX reads a uint16-sized NEX qBuffer.
func (buffer *QBuffer) UnmarshalNEX(reader *Reader) error {
	*buffer = QBuffer(reader.QBuffer())
	return reader.Err()
}

// RVConnectionData is common connection information returned by ticket
// granting. SpecialProtocols contains protocol IDs enabled on that server.
type RVConnectionData struct {
	RegularProtocols StationURL
	SpecialProtocols []uint8
	SpecialURL       StationURL
	CurrentTime      DateTime
}

// MarshalNEX writes RVConnectionData. Revision 1 adds CurrentTime.
func (connection RVConnectionData) MarshalNEX(writer *Writer, revision uint8) error {
	if err := connection.RegularProtocols.MarshalNEX(writer); err != nil {
		return err
	}
	writer.Uint32(uint32(len(connection.SpecialProtocols)))
	for _, protocol := range connection.SpecialProtocols {
		writer.Uint8(protocol)
	}
	if err := connection.SpecialURL.MarshalNEX(writer); err != nil {
		return err
	}
	if revision > 0 {
		writer.Uint64(uint64(connection.CurrentTime))
	}
	return writer.Err()
}

// UnmarshalNEX reads RVConnectionData for the requested structure revision.
func (connection *RVConnectionData) UnmarshalNEX(reader *Reader, revision uint8) error {
	if err := connection.RegularProtocols.UnmarshalNEX(reader); err != nil {
		return err
	}
	count := reader.Uint32()
	if reader.Err() != nil {
		return reader.Err()
	}
	if count > 1<<16 {
		return errors.New("nex: special protocol count is too large")
	}
	connection.SpecialProtocols = make([]uint8, int(count))
	for index := range connection.SpecialProtocols {
		connection.SpecialProtocols[index] = reader.Uint8()
	}
	if err := connection.SpecialURL.UnmarshalNEX(reader); err != nil {
		return err
	}
	if revision > 0 {
		connection.CurrentTime = DateTime(reader.Uint64())
	}
	return reader.Err()
}

const (
	VariantNone byte = iota
	VariantInt64
	VariantDouble
	VariantBool
	VariantString
	VariantDateTime
	VariantUint64
)

// Variant is the common NEX dynamic-value type.
type Variant struct {
	Type  byte
	Value any
}

// MarshalNEX writes a supported common NEX Variant.
func (variant Variant) MarshalNEX(writer *Writer) error {
	writer.Uint8(variant.Type)
	switch variant.Type {
	case VariantNone:
		if variant.Value != nil {
			return errors.New("nex: None Variant must have nil value")
		}
	case VariantInt64:
		value, ok := variant.Value.(int64)
		if !ok {
			return errors.New("nex: int64 Variant has a mismatched value")
		}
		writer.Int64(value)
	case VariantDouble:
		value, ok := variant.Value.(float64)
		if !ok {
			return errors.New("nex: double Variant has a mismatched value")
		}
		writer.Float64(value)
	case VariantBool:
		value, ok := variant.Value.(bool)
		if !ok {
			return errors.New("nex: bool Variant has a mismatched value")
		}
		writer.Bool(value)
	case VariantString:
		value, ok := variant.Value.(string)
		if !ok {
			return errors.New("nex: String Variant has a mismatched value")
		}
		writer.String(value)
	case VariantDateTime:
		value, ok := variant.Value.(DateTime)
		if !ok {
			return errors.New("nex: DateTime Variant has a mismatched value")
		}
		writer.Uint64(uint64(value))
	case VariantUint64:
		value, ok := variant.Value.(uint64)
		if !ok {
			return errors.New("nex: uint64 Variant has a mismatched value")
		}
		writer.Uint64(value)
	default:
		return fmt.Errorf("nex: unsupported Variant tag %d", variant.Type)
	}
	return writer.Err()
}

// UnmarshalNEX reads a common NEX Variant.
func (variant *Variant) UnmarshalNEX(reader *Reader) error {
	variant.Type = reader.Uint8()
	if reader.Err() != nil {
		return reader.Err()
	}
	switch variant.Type {
	case VariantNone:
		variant.Value = nil
	case VariantInt64:
		variant.Value = reader.Int64()
	case VariantDouble:
		variant.Value = reader.Float64()
	case VariantBool:
		variant.Value = reader.Bool()
	case VariantString:
		variant.Value = reader.String()
	case VariantDateTime:
		variant.Value = DateTime(reader.Uint64())
	case VariantUint64:
		variant.Value = reader.Uint64()
	default:
		return fmt.Errorf("nex: unsupported Variant tag %d", variant.Type)
	}
	return reader.Err()
}

// AnyDataHolder carries a polymorphic NEX data object with its type name.
type AnyDataHolder struct {
	TypeName string
	Data     []byte
}

// DataFactory constructs one registered polymorphic NEX data structure.
type DataFactory func() StructureCodec

// DataRegistry maps NEX DataHolder type names to structure codecs.
type DataRegistry struct {
	mu        sync.RWMutex
	factories map[string]DataFactory
}

// NewDataRegistry creates an empty, concurrency-safe data type registry.
func NewDataRegistry() *DataRegistry {
	return &DataRegistry{factories: make(map[string]DataFactory)}
}

// Register associates a wire type name with a structure factory.
func (registry *DataRegistry) Register(name string, factory DataFactory) error {
	if name == "" || factory == nil {
		return errors.New("nex: data type name and factory are required")
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if _, exists := registry.factories[name]; exists {
		return fmt.Errorf("nex: data type %q is already registered", name)
	}
	registry.factories[name] = factory
	return nil
}

// Decode resolves and decodes a holder using this registry.
func (registry *DataRegistry) Decode(holder AnyDataHolder) (StructureCodec, error) {
	registry.mu.RLock()
	factory, exists := registry.factories[holder.TypeName]
	registry.mu.RUnlock()
	if !exists {
		return nil, fmt.Errorf("nex: unknown data type %q", holder.TypeName)
	}
	value := factory()
	if value == nil {
		return nil, fmt.Errorf("nex: data factory %q returned nil", holder.TypeName)
	}
	reader := NewReader(holder.Data)
	if err := DecodeStructure(reader, value); err != nil {
		return nil, err
	}
	if reader.Remaining() != 0 {
		return nil, fmt.Errorf("nex: data type %q has %d trailing bytes", holder.TypeName, reader.Remaining())
	}
	return value, nil
}

// Encode serializes a registered structure into a NEX DataHolder.
func (registry *DataRegistry) Encode(name string, value StructureCodec) (AnyDataHolder, error) {
	registry.mu.RLock()
	_, exists := registry.factories[name]
	registry.mu.RUnlock()
	if !exists {
		return AnyDataHolder{}, fmt.Errorf("nex: unknown data type %q", name)
	}
	writer := NewWriter()
	if err := EncodeStructure(writer, value); err != nil {
		return AnyDataHolder{}, err
	}
	data, err := writer.Bytes()
	if err != nil {
		return AnyDataHolder{}, err
	}
	return AnyDataHolder{TypeName: name, Data: data}, nil
}

// MarshalNEX writes the common type-name and nested-buffer holder format.
func (holder AnyDataHolder) MarshalNEX(writer *Writer) error {
	writer.String(holder.TypeName)
	inner := NewWriter()
	inner.Buffer(holder.Data)
	innerData, err := inner.Bytes()
	if err != nil {
		return err
	}
	writer.Buffer(innerData)
	return writer.Err()
}

// UnmarshalNEX reads the common type-name and nested-buffer holder format.
func (holder *AnyDataHolder) UnmarshalNEX(reader *Reader) error {
	holder.TypeName = reader.String()
	inner := NewReader(reader.Buffer())
	holder.Data = inner.Buffer()
	if err := inner.Err(); err != nil {
		return err
	}
	return reader.Err()
}

// Entry is one key/value pair in an NEX Map.
type Entry[K comparable, V any] struct {
	Key   K
	Value V
}

// WriteList writes a uint32 count and each encoded item.
func WriteList[T any](writer *Writer, values []T, encode func(*Writer, T) error) error {
	if uint64(len(values)) > math.MaxUint32 {
		return errors.New("nex: List is too large")
	}
	writer.Uint32(uint32(len(values)))
	for _, value := range values {
		if err := encode(writer, value); err != nil {
			return err
		}
	}
	return writer.Err()
}

// ReadList reads a uint32 count and decodes each item, with a defensive cap.
func ReadList[T any](reader *Reader, decode func(*Reader) (T, error)) ([]T, error) {
	count := reader.Uint32()
	if err := reader.Err(); err != nil {
		return nil, err
	}
	if count > 1<<20 {
		return nil, errors.New("nex: List entry limit exceeded")
	}
	values := make([]T, 0, int(count))
	for index := uint32(0); index < count; index++ {
		value, err := decode(reader)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, reader.Err()
}

// WriteMap encodes an NEX Map as a list of key/value pairs.
func WriteMap[K comparable, V any](writer *Writer, values []Entry[K, V], encodeKey func(*Writer, K) error, encodeValue func(*Writer, V) error) error {
	return WriteList(writer, values, func(writer *Writer, entry Entry[K, V]) error {
		if err := encodeKey(writer, entry.Key); err != nil {
			return err
		}
		return encodeValue(writer, entry.Value)
	})
}

// ReadMap decodes an NEX Map list of key/value pairs.
func ReadMap[K comparable, V any](reader *Reader, decodeKey func(*Reader) (K, error), decodeValue func(*Reader) (V, error)) ([]Entry[K, V], error) {
	return ReadList(reader, func(reader *Reader) (Entry[K, V], error) {
		key, err := decodeKey(reader)
		if err != nil {
			return Entry[K, V]{}, err
		}
		value, err := decodeValue(reader)
		return Entry[K, V]{Key: key, Value: value}, err
	})
}
