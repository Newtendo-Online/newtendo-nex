package nex

import (
	"encoding/binary"
	"errors"
	"math"
	"unicode/utf16"
)

// StreamOut encodes NEX values in little-endian wire order.
type StreamOut struct {
	data     []byte
	err      error
	settings Settings
}

// NewStreamOut creates an encoder using the default Switch NEX settings.
func NewStreamOut() *StreamOut {
	return &StreamOut{settings: DefaultSettings()}
}

// NewStreamOutWithSettings creates an encoder after validating the supplied profile.
func NewStreamOutWithSettings(settings Settings) (*StreamOut, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &StreamOut{settings: settings}, nil
}

// Err returns the first encoding error recorded by the stream.
func (w *StreamOut) Err() error { return w.err }

// Settings returns the NEX profile used by the stream.
func (w *StreamOut) Settings() Settings { return w.settings }

// Bytes returns a copy of the encoded stream and any recorded error.
func (w *StreamOut) Bytes() ([]byte, error) {
	return append([]byte(nil), w.data...), w.err
}

// Uint8 appends an unsigned byte in little-endian stream order.
func (w *StreamOut) Uint8(value uint8) {
	w.data = append(w.data, value)
}

// Bool appends a NEX boolean as one byte.
func (w *StreamOut) Bool(value bool) {
	if value {
		w.Uint8(1)
		return
	}
	w.Uint8(0)
}

// Uint16 appends a 16-bit unsigned integer in little-endian order.
func (w *StreamOut) Uint16(value uint16) {
	var data [2]byte
	binary.LittleEndian.PutUint16(data[:], value)
	w.data = append(w.data, data[:]...)
}

// Uint32 appends a 32-bit unsigned integer in little-endian order.
func (w *StreamOut) Uint32(value uint32) {
	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], value)
	w.data = append(w.data, data[:]...)
}

// Int32 appends a 32-bit signed integer using its two's-complement bits.
func (w *StreamOut) Int32(value int32) { w.Uint32(uint32(value)) }

// Uint64 appends a 64-bit unsigned integer in little-endian order.
func (w *StreamOut) Uint64(value uint64) {
	var data [8]byte
	binary.LittleEndian.PutUint64(data[:], value)
	w.data = append(w.data, data[:]...)
}

// Int64 appends a 64-bit signed integer using its two's-complement bits.
func (w *StreamOut) Int64(value int64) { w.Uint64(uint64(value)) }

// Float32 appends the IEEE 754 bits of a 32-bit float.
func (w *StreamOut) Float32(value float32) { w.Uint32(math.Float32bits(value)) }

// Float64 appends the IEEE 754 bits of a 64-bit float.
func (w *StreamOut) Float64(value float64) { w.Uint64(math.Float64bits(value)) }

// PID appends a principal ID using the configured PID width.
func (w *StreamOut) PID(value PID) {
	if w.settings.PIDSize == 4 {
		if uint64(value) > math.MaxUint32 {
			w.err = errors.New("nex: PID exceeds configured 32-bit width")
			return
		}
		w.Uint32(uint32(value))
		return
	}
	w.Uint64(uint64(value))
}

// Result appends a NEX result code as a 32-bit unsigned integer.
func (w *StreamOut) Result(value Result) { w.Uint32(uint32(value)) }

// String appends a NEX UTF-8 string with a 16-bit length and trailing NUL.
func (w *StreamOut) String(value string) {
	data := []byte(value)
	if len(data) >= math.MaxUint16 {
		w.err = errors.New("nex: string is too long")
		return
	}
	w.Uint16(uint16(len(data) + 1))
	w.data = append(w.data, data...)
	w.data = append(w.data, 0)
}

// Buffer appends a byte slice prefixed by a 32-bit length.
func (w *StreamOut) Buffer(value []byte) {
	if uint64(len(value)) > math.MaxUint32 {
		w.err = errors.New("nex: buffer is too large")
		return
	}
	w.Uint32(uint32(len(value)))
	w.data = append(w.data, value...)
}

// QBuffer appends a byte slice prefixed by a 16-bit length.
func (w *StreamOut) QBuffer(value []byte) {
	if len(value) > math.MaxUint16 {
		w.err = errors.New("nex: qBuffer is too large")
		return
	}
	w.Uint16(uint16(len(value)))
	w.data = append(w.data, value...)
}

// WString appends a UTF-16 string prefixed by its 32-bit code-unit count.
func (w *StreamOut) WString(value string) {
	units := utf16.Encode([]rune(value))
	w.Uint32(uint32(len(units)))
	for _, unit := range units {
		w.Uint16(unit)
	}
}

// StreamIn decodes NEX values and remembers the first malformed-input error.
type StreamIn struct {
	data     []byte
	offset   int
	err      error
	settings Settings
}

// NewStreamIn creates a decoder using the default Switch NEX settings.
func NewStreamIn(data []byte) *StreamIn {
	return &StreamIn{data: data, settings: DefaultSettings()}
}

// NewStreamInWithSettings creates a decoder after validating the supplied profile.
func NewStreamInWithSettings(data []byte, settings Settings) (*StreamIn, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &StreamIn{data: data, settings: settings}, nil
}

// Err returns the first decoding error recorded by the stream.
func (r *StreamIn) Err() error { return r.err }

// Settings returns the NEX profile used by the stream.
func (r *StreamIn) Settings() Settings { return r.settings }

// Remaining returns the number of unread bytes in the stream.
func (r *StreamIn) Remaining() int { return len(r.data) - r.offset }

// take consumes size bytes or records an error when the stream is truncated.
func (r *StreamIn) take(size int) []byte {
	if r.err != nil {
		return nil
	}
	if size < 0 || size > r.Remaining() {
		r.err = errors.New("nex: truncated stream")
		return nil
	}
	data := r.data[r.offset : r.offset+size]
	r.offset += size
	return data
}

// Uint8 reads an unsigned byte from the stream.
func (r *StreamIn) Uint8() uint8 {
	data := r.take(1)
	if data == nil {
		return 0
	}
	return data[0]
}

// Bool reads a NEX boolean encoded as one byte.
func (r *StreamIn) Bool() bool { return r.Uint8() != 0 }

// Uint16 reads a 16-bit unsigned integer in little-endian order.
func (r *StreamIn) Uint16() uint16 {
	data := r.take(2)
	if data == nil {
		return 0
	}
	return binary.LittleEndian.Uint16(data)
}

// Uint32 reads a 32-bit unsigned integer in little-endian order.
func (r *StreamIn) Uint32() uint32 {
	data := r.take(4)
	if data == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(data)
}

// Int32 reads a 32-bit signed integer from its two's-complement bits.
func (r *StreamIn) Int32() int32 { return int32(r.Uint32()) }

// Uint64 reads a 64-bit unsigned integer in little-endian order.
func (r *StreamIn) Uint64() uint64 {
	data := r.take(8)
	if data == nil {
		return 0
	}
	return binary.LittleEndian.Uint64(data)
}

// Int64 reads a 64-bit signed integer from its two's-complement bits.
func (r *StreamIn) Int64() int64 { return int64(r.Uint64()) }

// Float32 reads a 32-bit IEEE 754 floating-point value.
func (r *StreamIn) Float32() float32 { return math.Float32frombits(r.Uint32()) }

// Float64 reads a 64-bit IEEE 754 floating-point value.
func (r *StreamIn) Float64() float64 { return math.Float64frombits(r.Uint64()) }

// PID reads a principal ID using the configured PID width.
func (r *StreamIn) PID() PID {
	if r.settings.PIDSize == 4 {
		return PID(r.Uint32())
	}
	return PID(r.Uint64())
}

// Result reads a 32-bit NEX result code.
func (r *StreamIn) Result() Result { return Result(r.Uint32()) }

// String reads a NEX UTF-8 string with a 16-bit length and trailing NUL.
func (r *StreamIn) String() string {
	size := int(r.Uint16())
	if size == 0 {
		r.err = errors.New("nex: NEX string has no terminator")
		return ""
	}
	data := r.take(size)
	if data == nil {
		return ""
	}
	if data[len(data)-1] != 0 {
		r.err = errors.New("nex: NEX string is missing its terminator")
		return ""
	}
	return string(data[:len(data)-1])
}

// Buffer reads a byte slice prefixed by a 32-bit length.
func (r *StreamIn) Buffer() []byte {
	size := r.Uint32()
	if size > uint32(r.Remaining()) {
		r.err = errors.New("nex: buffer length exceeds remaining stream")
		return nil
	}
	return append([]byte(nil), r.take(int(size))...)
}

// QBuffer reads a byte slice prefixed by a 16-bit length.
func (r *StreamIn) QBuffer() []byte {
	size := r.Uint16()
	if int(size) > r.Remaining() {
		r.err = errors.New("nex: qBuffer length exceeds remaining stream")
		return nil
	}
	return append([]byte(nil), r.take(int(size))...)
}

// WString reads a UTF-16 string prefixed by its 32-bit code-unit count.
func (r *StreamIn) WString() string {
	count := r.Uint32()
	if count > uint32(r.Remaining()/2) {
		r.err = errors.New("nex: WString length exceeds remaining stream")
		return ""
	}
	units := make([]uint16, int(count))
	for i := range units {
		units[i] = r.Uint16()
	}
	return string(utf16.Decode(units))
}
