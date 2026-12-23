package nex

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
)

const (
	PacketMagic        byte = 0x80
	PacketHeaderSize        = 12
	StreamTypeRVSecure      = 0x0A
)

type PacketType uint8

const (
	PacketSYN          PacketType = 0x00
	PacketConnect      PacketType = 0x01
	PacketData         PacketType = 0x02
	PacketDisconnect   PacketType = 0x03
	PacketPing         PacketType = 0x04
	PacketPiaKeepalive PacketType = 0x08
)

const (
	FlagACK      uint16 = 0x0001
	FlagReliable uint16 = 0x0002
	FlagNeedACK  uint16 = 0x0004
	FlagHasSize  uint16 = 0x0008
	FlagMultiACK uint16 = 0x0200
)

const (
	optionSupport             byte = 0x00
	optionConnectionSignature byte = 0x01
	optionLiteSignature       byte = 0x80
)

var ErrMalformedPacket = errors.New("nex: malformed PRUDPLite packet")
var connectionSignatureKey = []byte{0x26, 0xc3, 0x1f, 0x38, 0x1e, 0x46, 0xd6, 0xeb, 0x38, 0xe1, 0xaf, 0x6a, 0xb7, 0x0d, 0x11}

// Packet is one Switch PRUDPLite frame.
type Packet struct {
	Type                PacketType
	Flags               uint16
	SourceType          uint8
	SourcePort          uint8
	DestType            uint8
	DestPort            uint8
	FragmentID          uint8
	PacketID            uint16
	MinorVersion        uint8
	SupportedFunctions  uint32
	ConnectionSignature []byte
	Signature           []byte
	Payload             []byte
}

// HasFlag reports whether the packet has every bit in flag set.
func (p Packet) HasFlag(flag uint16) bool { return p.Flags&flag != 0 }

// MarshalBinary encodes a Switch PRUDPLite packet and its options.
func (p Packet) MarshalBinary() ([]byte, error) {
	if p.Type > PacketPing && p.Type != PacketPiaKeepalive {
		return nil, fmt.Errorf("%w: unsupported type %d", ErrMalformedPacket, p.Type)
	}
	if p.SourceType > 15 || p.DestType > 15 || p.SupportedFunctions > 0x00ffffff || len(p.Payload) > 65535 {
		return nil, ErrMalformedPacket
	}
	options, err := p.marshalOptions()
	if err != nil {
		return nil, err
	}
	if len(options) > 255 {
		return nil, ErrMalformedPacket
	}
	data := make([]byte, PacketHeaderSize+len(options)+len(p.Payload))
	data[0] = PacketMagic
	data[1] = byte(len(options))
	binary.LittleEndian.PutUint16(data[2:4], uint16(len(p.Payload)))
	data[4] = p.SourceType<<4 | p.DestType
	data[5] = p.SourcePort
	data[6] = p.DestPort
	data[7] = p.FragmentID
	binary.LittleEndian.PutUint16(data[8:10], uint16(p.Type)|p.Flags<<4)
	binary.LittleEndian.PutUint16(data[10:12], p.PacketID)
	copy(data[PacketHeaderSize:], options)
	copy(data[PacketHeaderSize+len(options):], p.Payload)
	return data, nil
}

// marshalOptions encodes the packet options required by its type and flags.
func (p Packet) marshalOptions() ([]byte, error) {
	var options []byte
	put := func(id byte, value []byte) {
		options = append(options, id, byte(len(value)))
		options = append(options, value...)
	}
	if p.Type == PacketSYN || p.Type == PacketConnect {
		var value [4]byte
		binary.LittleEndian.PutUint32(value[:], uint32(p.MinorVersion)|p.SupportedFunctions<<8)
		put(optionSupport, value[:])
	}
	if p.Type == PacketSYN && p.HasFlag(FlagACK) {
		if len(p.ConnectionSignature) != md5.Size {
			return nil, ErrMalformedPacket
		}
		put(optionConnectionSignature, p.ConnectionSignature)
	}
	if p.Type == PacketConnect && !p.HasFlag(FlagACK) {
		if len(p.Signature) != md5.Size {
			return nil, ErrMalformedPacket
		}
		put(optionLiteSignature, p.Signature)
	}
	return options, nil
}

// ParsePacket decodes one complete Switch PRUDPLite packet.
func ParsePacket(data []byte) (Packet, error) {
	var p Packet
	if len(data) < PacketHeaderSize || data[0] != PacketMagic {
		return p, ErrMalformedPacket
	}
	optionSize := int(data[1])
	payloadSize := int(binary.LittleEndian.Uint16(data[2:4]))
	if len(data) != PacketHeaderSize+optionSize+payloadSize {
		return p, ErrMalformedPacket
	}
	p.SourceType = data[4] >> 4
	p.DestType = data[4] & 15
	p.SourcePort, p.DestPort, p.FragmentID = data[5], data[6], data[7]
	typeFlags := binary.LittleEndian.Uint16(data[8:10])
	p.Type = PacketType(typeFlags & 15)
	p.Flags = typeFlags >> 4
	p.PacketID = binary.LittleEndian.Uint16(data[10:12])
	if p.Type > PacketPing && p.Type != PacketPiaKeepalive {
		return Packet{}, ErrMalformedPacket
	}
	if err := p.parseOptions(data[PacketHeaderSize : PacketHeaderSize+optionSize]); err != nil {
		return Packet{}, err
	}
	p.Payload = append([]byte(nil), data[PacketHeaderSize+optionSize:]...)
	return p, nil
}

// parseOptions decodes the options attached to a packet.
func (p *Packet) parseOptions(data []byte) error {
	seenSupport := false
	for offset := 0; offset < len(data); {
		if offset+2 > len(data) {
			return ErrMalformedPacket
		}
		id, size := data[offset], int(data[offset+1])
		offset += 2
		if offset+size > len(data) {
			return ErrMalformedPacket
		}
		value := data[offset : offset+size]
		offset += size
		switch id {
		case optionSupport:
			if size != 4 {
				return ErrMalformedPacket
			}
			bits := binary.LittleEndian.Uint32(value)
			p.MinorVersion = uint8(bits)
			p.SupportedFunctions = bits >> 8
			seenSupport = true
		case optionConnectionSignature:
			if p.Type != PacketSYN || !p.HasFlag(FlagACK) || size != md5.Size {
				return ErrMalformedPacket
			}
			p.ConnectionSignature = append([]byte(nil), value...)
		case optionLiteSignature:
			if p.Type != PacketConnect || p.HasFlag(FlagACK) || size != md5.Size {
				return ErrMalformedPacket
			}
			p.Signature = append([]byte(nil), value...)
		default:
			// Unknown options are skipped rather than rejected: real consoles and
			// future minor versions can send option IDs this version does not
			// model yet, and the TLV layout lets us step over them safely.
		}
	}
	if (p.Type == PacketSYN || p.Type == PacketConnect) && !seenSupport {
		return ErrMalformedPacket
	}
	return nil
}

// ConnectionSignature derives the Lite connection signature for a remote address.
func ConnectionSignature(address string) []byte {
	host, portText, err := net.SplitHostPort(address)
	if err == nil {
		ip := net.ParseIP(host).To4()
		port, portErr := strconv.Atoi(portText)
		if ip != nil && portErr == nil && port >= 0 && port <= 65535 {
			input := append([]byte(nil), ip...)
			var encodedPort [2]byte
			binary.BigEndian.PutUint16(encodedPort[:], uint16(port))
			input = append(input, encodedPort[:]...)
			mac := hmac.New(md5.New, connectionSignatureKey)
			_, _ = mac.Write(input)
			return mac.Sum(nil)
		}
	}
	value := make([]byte, md5.Size)
	if _, err := rand.Read(value); err != nil {
		return make([]byte, md5.Size)
	}
	return value
}

// LiteSignature computes the PRUDPLite CONNECT signature from the access key.
func LiteSignature(accessKey string, connectionSignature []byte) []byte {
	key := md5.Sum([]byte(accessKey))
	message := append(append([]byte(nil), key[:]...), connectionSignature...)
	mac := hmac.New(md5.New, key[:])
	_, _ = mac.Write(message)
	return mac.Sum(nil)
}
