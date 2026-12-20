package nex

import "fmt"

// Reassembler joins one sequential PRUDPLite fragment run. Fragment IDs count
// upward from 1, and the final fragment uses ID 0.
type Reassembler struct {
	parts [][]byte
	next  byte
}

// Push returns the complete packet once every fragment in the run has arrived.
func (r *Reassembler) Push(packet Packet) (Packet, bool, error) {
	if packet.FragmentID == 0 && r.next == 0 {
		return packet, true, nil
	}

	if packet.FragmentID == 0 {
		packet.Payload = joinFragments(append(r.parts, packet.Payload))
		packet.FragmentID = 0
		r.parts = nil
		r.next = 0
		return packet, true, nil
	}

	if r.next == 0 {
		if packet.FragmentID != 1 {
			return Packet{}, false, fmt.Errorf("nex: fragment stream starts at %d", packet.FragmentID)
		}
		r.next = 1
	} else if packet.FragmentID != r.next {
		return Packet{}, false, fmt.Errorf("nex: received fragment %d, expected %d", packet.FragmentID, r.next)
	}

	r.parts = append(r.parts, append([]byte(nil), packet.Payload...))
	r.next++
	if r.next == 0 {
		return Packet{}, false, errorsFragmentOverflow
	}
	return Packet{}, false, nil
}

var errorsFragmentOverflow = fmt.Errorf("nex: fragment sequence overflow")

func joinFragments(parts [][]byte) []byte {
	totalLength := 0
	for _, part := range parts {
		totalLength += len(part)
	}

	data := make([]byte, 0, totalLength)
	for _, part := range parts {
		data = append(data, part...)
	}
	return data
}

// FragmentPacket splits a DATA packet into PRUDPLite fragments. Sequence IDs
// are assigned by the transport after the packet has been split.
func FragmentPacket(packet Packet, maxPayload int) ([]Packet, error) {
	if maxPayload <= 0 {
		return nil, fmt.Errorf("nex: fragment size must be positive")
	}
	if maxPayload > 65535 {
		maxPayload = 65535
	}
	if packet.Type != TypeData || len(packet.Payload) <= maxPayload {
		packet.FragmentID = 0
		return []Packet{packet}, nil
	}

	fragmentCount := (len(packet.Payload) + maxPayload - 1) / maxPayload
	if fragmentCount > 255 {
		return nil, fmt.Errorf("nex: payload needs %d fragments; maximum is 255", fragmentCount)
	}

	fragments := make([]Packet, 0, fragmentCount)
	for index := 0; index < fragmentCount; index++ {
		start := index * maxPayload
		end := start + maxPayload
		if end > len(packet.Payload) {
			end = len(packet.Payload)
		}

		fragment := packet
		fragment.Payload = append([]byte(nil), packet.Payload[start:end]...)
		fragment.FragmentID = byte(index + 1)
		if index == fragmentCount-1 {
			fragment.FragmentID = 0
		}
		fragments = append(fragments, fragment)
	}
	return fragments, nil
}
