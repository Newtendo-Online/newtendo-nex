package nex

import "errors"

var ErrFragmentSequence = errors.New("nex: invalid PRUDPLite fragment sequence")

type Reassembler struct {
	parts [][]byte
	next  uint8
}

// Push adds a fragment and returns a complete packet when the sequence ends.
func (r *Reassembler) Push(packet Packet) (Packet, bool, error) {
	if packet.FragmentID == 0 && r.next == 0 {
		return packet, true, nil
	}
	if packet.FragmentID == 0 {
		packet.Payload = joinFragments(append(r.parts, packet.Payload))
		r.parts = nil
		r.next = 0
		return packet, true, nil
	}
	if r.next == 0 && packet.FragmentID != 1 || r.next != 0 && packet.FragmentID != r.next {
		r.parts = nil
		r.next = 0
		return Packet{}, false, ErrFragmentSequence
	}
	r.parts = append(r.parts, append([]byte(nil), packet.Payload...))
	r.next = packet.FragmentID + 1
	if r.next == 0 {
		return Packet{}, false, ErrFragmentSequence
	}
	return Packet{}, false, nil
}

// joinFragments concatenates fragment payloads in their received order.
func joinFragments(parts [][]byte) []byte {
	total := 0
	for _, part := range parts {
		total += len(part)
	}
	joined := make([]byte, 0, total)
	for _, part := range parts {
		joined = append(joined, part...)
	}
	return joined
}

// FragmentPacket splits a DATA packet into payload chunks no larger than maxPayload.
func FragmentPacket(packet Packet, maxPayload int) ([]Packet, error) {
	if maxPayload <= 0 {
		return nil, errors.New("nex: fragment size must be positive")
	}
	if packet.Type != PacketData || packet.HasFlag(FlagACK) || len(packet.Payload) <= maxPayload {
		if !packet.HasFlag(FlagACK) {
			packet.FragmentID = 0
		}
		return []Packet{packet}, nil
	}
	count := (len(packet.Payload) + maxPayload - 1) / maxPayload
	if count > 255 {
		return nil, errors.New("nex: packet requires too many fragments")
	}
	fragments := make([]Packet, 0, count)
	for i := 0; i < count; i++ {
		start := i * maxPayload
		end := start + maxPayload
		if end > len(packet.Payload) {
			end = len(packet.Payload)
		}
		part := packet
		part.FragmentID = uint8(i + 1)
		part.PacketID = packet.PacketID + uint16(i)
		if i == count-1 {
			part.FragmentID = 0
		}
		part.Payload = append([]byte(nil), packet.Payload[start:end]...)
		fragments = append(fragments, part)
	}
	return fragments, nil
}
