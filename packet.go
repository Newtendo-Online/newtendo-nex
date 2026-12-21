// Package nex implements the Nintendo Switch PRUDPLite packet format.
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
	MagicLite           = byte(0x80)
	LiteHeaderSize      = 12
)

// PacketType is a packet type used by Switch PRUDPLite/Pia.
type PacketType uint8

const (
	TypeSYN PacketType = iota
	TypeConnect
	TypeData
	TypeDisconnect
	TypePing
)

// TypePiaKeepalive is the undocumented Pia packet 8 used as a reliable
// keepalive by some title/client versions.
const TypePiaKeepalive PacketType = 8

const (
	FlagACK uint16 = 1 << iota
	FlagReliable
	FlagNeedACK
	FlagHasSize
)

const FlagMultiACK uint16 = 0x0200

const (
	optionSupport           byte = 0
	optionConnectionSig     byte = 1
	optionConnectionSigLite byte = 0x80
)

var (
	ErrMalformedPacket   = errors.New("nex: malformed PRUDPLite packet")
	ErrUnsupportedOption = errors.New("nex: unsupported PRUDPLite option")
	liteConnSigKey       = []byte{0x26, 0xc3, 0x1f, 0x38, 0x1e, 0x46, 0xd6, 0xeb, 0x38, 0xe1, 0xaf, 0x6a, 0xb7, 0x0d, 0x11}
)

// Packet is one Switch PRUDPLite frame. It intentionally models the Lite
// header directly: source/destination stream types, virtual ports, fragment
// ID, packet ID, optional handshake fields and payload.
type Packet struct {
	Type                PacketType
	Flags               uint16
	SourceType          uint8
	SourcePort          uint8
	DestType            uint8
	DestPort            uint8
	FragmentID          uint8
	PacketID            uint16
	Signature           []byte
	ConnectionSignature []byte
	MinorVersion        uint8
	SupportedFunc       uint32
	Payload             []byte
}

// HasFlag reports whether the packet has flag set.
func (packet Packet) HasFlag(flag uint16) bool { return packet.Flags&flag != 0 }

// Encode serializes a Switch PRUDPLite packet with its type-specific options.
func (packet Packet) Encode() ([]byte, error) { return EncodePacket(&packet) }

// EncodePacket serializes one Switch PRUDPLite packet.
func EncodePacket(packet *Packet) ([]byte, error) {
	if packet == nil || !supportedPacketType(packet.Type) || packet.Flags > 0x0fff {
		return nil, ErrMalformedPacket
	}
	if packet.SourceType > 0x0f || packet.DestType > 0x0f {
		return nil, fmt.Errorf("%w: stream type exceeds four bits", ErrMalformedPacket)
	}
	if packet.SupportedFunc > 0x00ffffff {
		return nil, fmt.Errorf("%w: supported function mask exceeds 24 bits", ErrMalformedPacket)
	}
	if len(packet.Payload) > 0xffff {
		return nil, fmt.Errorf("%w: payload exceeds 65535 bytes", ErrMalformedPacket)
	}

	options, err := encodePacketOptions(packet)
	if err != nil {
		return nil, err
	}
	if len(options) > 0xff {
		return nil, ErrMalformedPacket
	}

	out := make([]byte, LiteHeaderSize+len(options)+len(packet.Payload))
	out[0] = MagicLite
	out[1] = byte(len(options))
	binary.LittleEndian.PutUint16(out[2:4], uint16(len(packet.Payload)))
	out[4] = (packet.SourceType << 4) | packet.DestType
	out[5] = packet.SourcePort
	out[6] = packet.DestPort
	out[7] = packet.FragmentID
	binary.LittleEndian.PutUint16(out[8:10], uint16(packet.Type)|(packet.Flags<<4))
	binary.LittleEndian.PutUint16(out[10:12], packet.PacketID)
	copy(out[LiteHeaderSize:], options)
	copy(out[LiteHeaderSize+len(options):], packet.Payload)
	return out, nil
}

func encodePacketOptions(packet *Packet) ([]byte, error) {
	var options []byte
	put := func(id byte, value []byte) {
		options = append(options, id, byte(len(value)))
		options = append(options, value...)
	}

	if packet.Type == TypeSYN || packet.Type == TypeConnect {
		var support [4]byte
		binary.LittleEndian.PutUint32(support[:], uint32(packet.MinorVersion)|(packet.SupportedFunc<<8))
		put(optionSupport, support[:])
	}
	if packet.Type == TypeSYN && packet.HasFlag(FlagACK) {
		if len(packet.ConnectionSignature) != md5.Size {
			return nil, fmt.Errorf("%w: SYN acknowledgement requires a 16-byte connection signature", ErrMalformedPacket)
		}
		put(optionConnectionSig, packet.ConnectionSignature)
	} else if packet.Type == TypeSYN && len(packet.ConnectionSignature) != 0 {
		return nil, fmt.Errorf("%w: connection signature on SYN request", ErrMalformedPacket)
	}
	if packet.Type == TypeConnect && !packet.HasFlag(FlagACK) {
		if len(packet.Signature) != md5.Size {
			return nil, fmt.Errorf("%w: CONNECT request requires a 16-byte Lite signature", ErrMalformedPacket)
		}
		put(optionConnectionSigLite, packet.Signature)
	} else if packet.Type == TypeConnect && len(packet.Signature) != 0 {
		return nil, fmt.Errorf("%w: Lite signature on CONNECT acknowledgement", ErrMalformedPacket)
	}
	if packet.Type != TypeSYN && packet.Type != TypeConnect && (len(packet.Signature) != 0 || len(packet.ConnectionSignature) != 0) {
		return nil, fmt.Errorf("%w: signatures are only valid on handshake packets", ErrMalformedPacket)
	}
	return options, nil
}

// Decode parses one complete PRUDPLite WebSocket message.
func Decode(data []byte) (Packet, error) {
	var packet Packet
	if len(data) < LiteHeaderSize || data[0] != MagicLite {
		return packet, ErrMalformedPacket
	}
	optionSize := int(data[1])
	payloadSize := int(binary.LittleEndian.Uint16(data[2:4]))
	if len(data) != LiteHeaderSize+optionSize+payloadSize {
		return packet, ErrMalformedPacket
	}
	packet.SourceType = data[4] >> 4
	packet.DestType = data[4] & 0x0f
	packet.SourcePort = data[5]
	packet.DestPort = data[6]
	packet.FragmentID = data[7]
	typeFlags := binary.LittleEndian.Uint16(data[8:10])
	packet.Type = PacketType(typeFlags & 0x0f)
	packet.Flags = typeFlags >> 4
	packet.PacketID = binary.LittleEndian.Uint16(data[10:12])
	if !supportedPacketType(packet.Type) {
		return Packet{}, fmt.Errorf("%w: unsupported Switch packet type %d", ErrMalformedPacket, packet.Type)
	}

	if err := decodePacketOptions(&packet, data[LiteHeaderSize:LiteHeaderSize+optionSize]); err != nil {
		return Packet{}, err
	}
	packet.Payload = append([]byte(nil), data[LiteHeaderSize+optionSize:]...)
	return packet, nil
}

func supportedPacketType(packetType PacketType) bool {
	return packetType <= TypePing || packetType == TypePiaKeepalive
}

func decodePacketOptions(packet *Packet, data []byte) error {
	seen := make(map[byte]bool)
	for offset := 0; offset < len(data); {
		if offset+2 > len(data) {
			return fmt.Errorf("%w: incomplete option header", ErrMalformedPacket)
		}
		id := data[offset]
		size := int(data[offset+1])
		offset += 2
		if offset+size > len(data) {
			return fmt.Errorf("%w: incomplete option value", ErrMalformedPacket)
		}
		if seen[id] {
			return fmt.Errorf("%w: duplicate option %d", ErrMalformedPacket, id)
		}
		seen[id] = true
		value := data[offset : offset+size]
		offset += size

		switch id {
		case optionSupport:
			if packet.Type != TypeSYN && packet.Type != TypeConnect {
				return fmt.Errorf("%w: support option on non-handshake packet", ErrMalformedPacket)
			}
			if size != 4 {
				return fmt.Errorf("%w: invalid support option length", ErrMalformedPacket)
			}
			support := binary.LittleEndian.Uint32(value)
			packet.MinorVersion = uint8(support)
			packet.SupportedFunc = support >> 8
		case optionConnectionSig:
			if packet.Type != TypeSYN || !packet.HasFlag(FlagACK) {
				return fmt.Errorf("%w: connection signature outside SYN acknowledgement", ErrMalformedPacket)
			}
			if size != md5.Size {
				return fmt.Errorf("%w: invalid connection signature length", ErrMalformedPacket)
			}
			packet.ConnectionSignature = append([]byte(nil), value...)
		case optionConnectionSigLite:
			if packet.Type != TypeConnect || packet.HasFlag(FlagACK) {
				return fmt.Errorf("%w: Lite signature outside CONNECT request", ErrMalformedPacket)
			}
			if size != md5.Size {
				return fmt.Errorf("%w: invalid Lite signature length", ErrMalformedPacket)
			}
			packet.Signature = append([]byte(nil), value...)
		default:
			return fmt.Errorf("%w: %d", ErrUnsupportedOption, id)
		}
	}
	if (packet.Type == TypeSYN || packet.Type == TypeConnect) && !seen[optionSupport] {
		return fmt.Errorf("%w: handshake packet has no support option", ErrMalformedPacket)
	}
	if packet.Type != TypeSYN && packet.Type != TypeConnect && len(data) != 0 {
		return fmt.Errorf("%w: options on non-handshake packet", ErrMalformedPacket)
	}

	if packet.Type == TypeSYN && packet.HasFlag(FlagACK) && len(packet.ConnectionSignature) == 0 {
		return fmt.Errorf("%w: SYN acknowledgement has no connection signature", ErrMalformedPacket)
	}
	if packet.Type == TypeConnect && !packet.HasFlag(FlagACK) && len(packet.Signature) == 0 {
		return fmt.Errorf("%w: CONNECT request has no Lite signature", ErrMalformedPacket)
	}
	if packet.Type != TypeSYN && packet.ConnectionSignature != nil {
		return fmt.Errorf("%w: connection signature on non-SYN packet", ErrMalformedPacket)
	}
	if packet.Type != TypeConnect && packet.Signature != nil {
		return fmt.Errorf("%w: Lite signature on non-CONNECT packet", ErrMalformedPacket)
	}
	return nil
}

// DecodePackets decodes complete packets from a byte stream and returns its
// incomplete suffix for the next read.
func DecodePackets(data []byte) ([]Packet, []byte, error) {
	var packets []Packet
	for len(data) >= LiteHeaderSize {
		if data[0] != MagicLite {
			return packets, data, ErrMalformedPacket
		}
		total := LiteHeaderSize + int(data[1]) + int(binary.LittleEndian.Uint16(data[2:4]))
		if len(data) < total {
			break
		}
		packet, err := Decode(data[:total])
		if err != nil {
			return packets, data, err
		}
		packets = append(packets, packet)
		data = data[total:]
	}
	return packets, append([]byte(nil), data...), nil
}

// ConnectionSignature computes the deterministic Lite signature for an IPv4
// peer. It uses a random 16-byte value when the address cannot be represented
// as an IPv4 host and port.
func ConnectionSignature(address string) []byte {
	host, portText, err := net.SplitHostPort(address)
	if err == nil {
		ip := net.ParseIP(host).To4()
		port, portErr := strconv.Atoi(portText)
		if ip != nil && portErr == nil && port >= 0 && port <= 0xffff {
			input := make([]byte, 6)
			copy(input, ip)
			binary.BigEndian.PutUint16(input[4:], uint16(port))
			mac := hmac.New(md5.New, liteConnSigKey)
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

// LiteSignature computes the CONNECT proof from an access key and SYN
// connection signature.
func LiteSignature(accessKey string, connectionSignature []byte) []byte {
	key := md5.Sum([]byte(accessKey))
	message := make([]byte, 0, len(key)+len(connectionSignature))
	message = append(message, key[:]...)
	message = append(message, connectionSignature...)
	mac := hmac.New(md5.New, key[:])
	_, _ = mac.Write(message)
	return mac.Sum(nil)
}

// LitePacketSignature returns the signature required by a CONNECT request.
func LitePacketSignature(accessKey string, packet *Packet, connectionSignature []byte) []byte {
	if packet == nil || packet.Type != TypeConnect || !packet.HasFlag(FlagNeedACK) || packet.HasFlag(FlagACK) {
		return nil
	}
	return LiteSignature(accessKey, connectionSignature)
}
