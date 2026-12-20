package nex

import (
	"errors"
	"fmt"
	"math"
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
	Scheme string
	Params map[string]string
}

// ParseStationURL parses strings such as prudps:/stream=10;sid=1;port=60091.
func ParseStationURL(value string) (StationURL, error) {
	separator := strings.IndexByte(value, ':')
	if separator <= 0 {
		return StationURL{}, errors.New("nex: StationURL is missing its scheme")
	}

	station := StationURL{
		Scheme: strings.ToLower(value[:separator]),
		Params: make(map[string]string),
	}
	parameters := strings.TrimLeft(value[separator+1:], "/")
	if parameters == "" {
		return station, nil
	}
	for _, pair := range strings.Split(parameters, ";") {
		key, parameter, found := strings.Cut(pair, "=")
		if !found || key == "" {
			return StationURL{}, fmt.Errorf("nex: invalid StationURL field %q", pair)
		}
		station.Params[key] = parameter
	}
	return station, nil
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
	return result.String()
}

// Get returns a StationURL parameter.
func (station StationURL) Get(key string) (string, bool) {
	value, ok := station.Params[key]
	return value, ok
}

// Set updates a StationURL parameter.
func (station *StationURL) Set(key, value string) {
	if station.Params == nil {
		station.Params = make(map[string]string)
	}
	station.Params[key] = value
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

// IsGlobal reports whether the URL is public and not behind NAT.
func (station StationURL) IsGlobal() bool { return station.IsPublic() && !station.IsBehindNAT() }

func (station StationURL) intParam(key string) int64 {
	value, err := strconv.ParseInt(station.Params[key], 10, 64)
	if err != nil {
		return 0
	}
	return value
}

// Clone returns an independent copy of the station parameters.
func (station StationURL) Clone() StationURL {
	clone := StationURL{Scheme: station.Scheme, Params: make(map[string]string, len(station.Params))}
	for key, value := range station.Params {
		clone.Params[key] = value
	}
	return clone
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
