package nex

import (
	"encoding/binary"
	"errors"
	"math"
	"unicode/utf16"
)

// Writer encodes the basic NEX stream types in little-endian order. Service
// schemas still decide the order and meaning of fields in each method.
type Writer struct {
	data     []byte
	err      error
	settings Settings
}

func NewWriter() *Writer { return &Writer{settings: SwitchV1Settings()} }

// NewWriterWithSettings creates a writer for an explicit NEX wire profile.
func NewWriterWithSettings(settings Settings) (*Writer, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &Writer{settings: settings}, nil
}

func (w *Writer) Bytes() ([]byte, error) { return append([]byte(nil), w.data...), w.err }
func (w *Writer) Err() error             { return w.err }
func (w *Writer) Uint8(v uint8)          { w.data = append(w.data, v) }
func (w *Writer) Bool(v bool) {
	if v {
		w.Uint8(1)
	} else {
		w.Uint8(0)
	}
}
func (w *Writer) Uint16(v uint16) {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	w.data = append(w.data, b[:]...)
}
func (w *Writer) Uint32(v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.data = append(w.data, b[:]...)
}
func (w *Writer) Int32(v int32) { w.Uint32(uint32(v)) }
func (w *Writer) Uint64(v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	w.data = append(w.data, b[:]...)
}
func (w *Writer) Int64(v int64)     { w.Uint64(uint64(v)) }
func (w *Writer) Float32(v float32) { w.Uint32(math.Float32bits(v)) }
func (w *Writer) Float64(v float64) { w.Uint64(math.Float64bits(v)) }
func (w *Writer) Blob(v []byte) {
	if uint64(len(v)) > math.MaxUint32 {
		w.err = errors.New("nex: blob too large")
		return
	}
	w.Uint32(uint32(len(v)))
	w.data = append(w.data, v...)
}

// String encodes a NEX String (uint16 byte length including a trailing NUL).
func (w *Writer) String(v string) {
	b := []byte(v)
	if len(b) >= math.MaxUint16 {
		w.err = errors.New("nex: NEX string too large")
		return
	}
	w.Uint16(uint16(len(b) + 1))
	w.data = append(w.data, b...)
	w.data = append(w.data, 0)
}

// Buffer encodes a NEX Buffer (uint32 length followed by bytes).
func (w *Writer) Buffer(v []byte) { w.Blob(v) }

// QBuffer encodes a NEX qBuffer (uint16 length followed by bytes).
func (w *Writer) QBuffer(v []byte) {
	if len(v) > math.MaxUint16 {
		w.err = errors.New("nex: qBuffer too large")
		return
	}
	w.Uint16(uint16(len(v)))
	w.data = append(w.data, v...)
}
func (w *Writer) WString(v string) {
	units := utf16.Encode([]rune(v))
	w.Uint32(uint32(len(units)))
	for _, u := range units {
		w.Uint16(u)
	}
}

// PID writes an NEX principal ID using the configured 32-bit or 64-bit width.
func (w *Writer) PID(value PID) {
	if w.settings.PIDSize == 4 {
		if uint64(value) > uint64(^uint32(0)) {
			w.err = errors.New("nex: PID does not fit configured 32-bit width")
			return
		}
		w.Uint32(uint32(value))
		return
	}
	w.Uint64(uint64(value))
}

// Result writes an NEX result code.
func (w *Writer) Result(value Result) { w.Uint32(uint32(value)) }

// Reader decodes basic NEX stream types and reports truncated or oversized data.
type Reader struct {
	data     []byte
	off      int
	err      error
	settings Settings
}

func NewReader(b []byte) *Reader { return &Reader{data: b, settings: SwitchV1Settings()} }

// NewReaderWithSettings creates a reader for an explicit NEX wire profile.
func NewReaderWithSettings(data []byte, settings Settings) (*Reader, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &Reader{data: data, settings: settings}, nil
}

func (r *Reader) Err() error     { return r.err }
func (r *Reader) Remaining() int { return len(r.data) - r.off }
func (r *Reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.data)-r.off {
		r.err = errors.New("nex: truncated NEX stream")
		return nil
	}
	b := r.data[r.off : r.off+n]
	r.off += n
	return b
}
func (r *Reader) Uint8() uint8 {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}
func (r *Reader) Bool() bool { return r.Uint8() != 0 }
func (r *Reader) Uint16() uint16 {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint16(b)
}
func (r *Reader) Uint32() uint32 {
	b := r.take(4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}
func (r *Reader) Int32() int32 { return int32(r.Uint32()) }
func (r *Reader) Uint64() uint64 {
	b := r.take(8)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint64(b)
}
func (r *Reader) Int64() int64     { return int64(r.Uint64()) }
func (r *Reader) Float32() float32 { return math.Float32frombits(r.Uint32()) }
func (r *Reader) Float64() float64 { return math.Float64frombits(r.Uint64()) }
func (r *Reader) Blob() []byte {
	n := r.Uint32()
	if n > uint32(r.Remaining()) {
		r.err = errors.New("nex: invalid NEX blob length")
		return nil
	}
	return append([]byte(nil), r.take(int(n))...)
}

// String decodes a NEX String and checks its required terminating NUL.
func (r *Reader) String() string {
	n := int(r.Uint16())
	if n == 0 {
		r.err = errors.New("nex: empty NEX string encoding")
		return ""
	}
	b := r.take(n)
	if b == nil {
		return ""
	}
	if b[len(b)-1] != 0 {
		r.err = errors.New("nex: unterminated NEX string")
		return ""
	}
	return string(b[:len(b)-1])
}
func (r *Reader) Buffer() []byte  { return r.Blob() }
func (r *Reader) QBuffer() []byte { n := int(r.Uint16()); return append([]byte(nil), r.take(n)...) }
func (r *Reader) WString() string {
	n := r.Uint32()
	if n > uint32(r.Remaining()/2) {
		r.err = errors.New("nex: invalid NEX wide string length")
		return ""
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = r.Uint16()
	}
	return string(utf16.Decode(u))
}

// PID reads an NEX principal ID using the configured width.
func (r *Reader) PID() PID {
	if r.settings.PIDSize == 4 {
		return PID(r.Uint32())
	}
	return PID(r.Uint64())
}

// Result reads an NEX result code.
func (r *Reader) Result() Result { return Result(r.Uint32()) }

// WriteStructure and ReadStructure implement the versioned NEX structure
// wrapper used by NEX 3.5 and newer. Structure fields remain schema-defined.
func WriteStructure(version uint8, fields []byte) ([]byte, error) {
	w := NewWriter()
	if uint64(len(fields)) > math.MaxUint32 {
		return nil, errors.New("nex: structure too large")
	}
	w.Uint8(version)
	w.Uint32(uint32(len(fields)))
	w.data = append(w.data, fields...)
	return w.Bytes()
}
func ReadStructure(r *Reader) (uint8, *Reader, error) {
	version := r.Uint8()
	n := r.Uint32()
	if r.err != nil {
		return 0, nil, r.err
	}
	if n > uint32(r.Remaining()) {
		return 0, nil, errors.New("nex: invalid structure size")
	}
	return version, NewReader(r.take(int(n))), r.err
}
