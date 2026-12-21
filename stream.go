package nex

import (
	"encoding/binary"
	"errors"
	"math"
	"unicode/utf16"
)

// Writer encodes NEX values in little-endian wire order.
type Writer struct {
	data     []byte
	err      error
	settings Settings
}

func NewWriter() *Writer {
	return &Writer{settings: DefaultSettings()}
}

func NewWriterWithSettings(settings Settings) (*Writer, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &Writer{settings: settings}, nil
}

func (w *Writer) Err() error { return w.err }

func (w *Writer) Settings() Settings { return w.settings }

func (w *Writer) Bytes() ([]byte, error) {
	return append([]byte(nil), w.data...), w.err
}

func (w *Writer) Uint8(value uint8) {
	w.data = append(w.data, value)
}

func (w *Writer) Bool(value bool) {
	if value {
		w.Uint8(1)
		return
	}
	w.Uint8(0)
}

func (w *Writer) Uint16(value uint16) {
	var data [2]byte
	binary.LittleEndian.PutUint16(data[:], value)
	w.data = append(w.data, data[:]...)
}

func (w *Writer) Uint32(value uint32) {
	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], value)
	w.data = append(w.data, data[:]...)
}

func (w *Writer) Int32(value int32) { w.Uint32(uint32(value)) }

func (w *Writer) Uint64(value uint64) {
	var data [8]byte
	binary.LittleEndian.PutUint64(data[:], value)
	w.data = append(w.data, data[:]...)
}

func (w *Writer) Int64(value int64) { w.Uint64(uint64(value)) }

func (w *Writer) Float32(value float32) { w.Uint32(math.Float32bits(value)) }
func (w *Writer) Float64(value float64) { w.Uint64(math.Float64bits(value)) }

func (w *Writer) PID(value PID) {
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

func (w *Writer) Result(value Result) { w.Uint32(uint32(value)) }

func (w *Writer) String(value string) {
	data := []byte(value)
	if len(data) >= math.MaxUint16 {
		w.err = errors.New("nex: string is too long")
		return
	}
	w.Uint16(uint16(len(data) + 1))
	w.data = append(w.data, data...)
	w.data = append(w.data, 0)
}

func (w *Writer) Buffer(value []byte) {
	if uint64(len(value)) > math.MaxUint32 {
		w.err = errors.New("nex: buffer is too large")
		return
	}
	w.Uint32(uint32(len(value)))
	w.data = append(w.data, value...)
}

func (w *Writer) QBuffer(value []byte) {
	if len(value) > math.MaxUint16 {
		w.err = errors.New("nex: qBuffer is too large")
		return
	}
	w.Uint16(uint16(len(value)))
	w.data = append(w.data, value...)
}

func (w *Writer) WString(value string) {
	units := utf16.Encode([]rune(value))
	w.Uint32(uint32(len(units)))
	for _, unit := range units {
		w.Uint16(unit)
	}
}

// Reader decodes NEX values and remembers the first malformed-input error.
type Reader struct {
	data     []byte
	offset   int
	err      error
	settings Settings
}

func NewReader(data []byte) *Reader {
	return &Reader{data: data, settings: DefaultSettings()}
}

func NewReaderWithSettings(data []byte, settings Settings) (*Reader, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &Reader{data: data, settings: settings}, nil
}

func (r *Reader) Err() error { return r.err }

func (r *Reader) Settings() Settings { return r.settings }

func (r *Reader) Remaining() int { return len(r.data) - r.offset }

func (r *Reader) take(size int) []byte {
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

func (r *Reader) Uint8() uint8 {
	data := r.take(1)
	if data == nil {
		return 0
	}
	return data[0]
}

func (r *Reader) Bool() bool { return r.Uint8() != 0 }

func (r *Reader) Uint16() uint16 {
	data := r.take(2)
	if data == nil {
		return 0
	}
	return binary.LittleEndian.Uint16(data)
}

func (r *Reader) Uint32() uint32 {
	data := r.take(4)
	if data == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(data)
}

func (r *Reader) Int32() int32 { return int32(r.Uint32()) }

func (r *Reader) Uint64() uint64 {
	data := r.take(8)
	if data == nil {
		return 0
	}
	return binary.LittleEndian.Uint64(data)
}

func (r *Reader) Int64() int64     { return int64(r.Uint64()) }
func (r *Reader) Float32() float32 { return math.Float32frombits(r.Uint32()) }
func (r *Reader) Float64() float64 { return math.Float64frombits(r.Uint64()) }

func (r *Reader) PID() PID {
	if r.settings.PIDSize == 4 {
		return PID(r.Uint32())
	}
	return PID(r.Uint64())
}

func (r *Reader) Result() Result { return Result(r.Uint32()) }

func (r *Reader) String() string {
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

func (r *Reader) Buffer() []byte {
	size := r.Uint32()
	if size > uint32(r.Remaining()) {
		r.err = errors.New("nex: buffer length exceeds remaining stream")
		return nil
	}
	return append([]byte(nil), r.take(int(size))...)
}

func (r *Reader) QBuffer() []byte {
	size := r.Uint16()
	if int(size) > r.Remaining() {
		r.err = errors.New("nex: qBuffer length exceeds remaining stream")
		return nil
	}
	return append([]byte(nil), r.take(int(size))...)
}

func (r *Reader) WString() string {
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
