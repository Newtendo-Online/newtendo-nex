package nex

import (
	"bytes"
	"context"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPacketLiteRoundTrip(t *testing.T) {
	connectionSignature := bytes.Repeat([]byte{0x31}, 16)
	packetSignature := bytes.Repeat([]byte{0x72}, 16)

	cases := []struct {
		name   string
		packet Packet
	}{
		{
			name: "SYN request",
			packet: Packet{
				Type:          TypeSYN,
				SourceType:    1,
				SourcePort:    3,
				DestType:      2,
				DestPort:      1,
				MinorVersion:  3,
				SupportedFunc: 0x1234,
				Payload:       []byte{0x01, 0x02},
			},
		},
		{
			name: "SYN acknowledgement",
			packet: Packet{
				Type:                TypeSYN,
				Flags:               FlagACK,
				PacketID:            0x1234,
				MinorVersion:        2,
				ConnectionSignature: connectionSignature,
			},
		},
		{
			name: "CONNECT request",
			packet: Packet{
				Type:         TypeConnect,
				Flags:        FlagNeedACK,
				MinorVersion: 2,
				Signature:    packetSignature,
				Payload:      []byte("connect payload"),
			},
		},
		{
			name: "CONNECT acknowledgement",
			packet: Packet{
				Type:         TypeConnect,
				Flags:        FlagACK,
				MinorVersion: 2,
				Payload:      []byte("accepted"),
			},
		},
		{
			name: "DATA",
			packet: Packet{
				Type:       TypeData,
				Flags:      FlagReliable | FlagNeedACK,
				PacketID:   0xabcd,
				FragmentID: 0,
				Payload:    []byte{0x10, 0x20, 0x30},
			},
		},
		{
			name: "DISCONNECT",
			packet: Packet{
				Type:  TypeDisconnect,
				Flags: FlagReliable | FlagNeedACK,
			},
		},
		{
			name:   "PING",
			packet: Packet{Type: TypePing},
		},
		{
			name: "Pia keepalive",
			packet: Packet{
				Type:     TypePiaKeepalive,
				Flags:    FlagNeedACK,
				PacketID: 0x2345,
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			encoded, err := testCase.packet.Encode()
			if err != nil {
				t.Fatalf("encode packet: %v", err)
			}
			if len(encoded) < LiteHeaderSize || encoded[0] != MagicLite {
				t.Fatalf("encoded packet has invalid Lite header: %x", encoded)
			}
			decoded, err := Decode(encoded)
			if err != nil {
				t.Fatalf("decode packet: %v", err)
			}
			if !reflect.DeepEqual(decoded, testCase.packet) {
				t.Fatalf("round trip mismatch\n got: %#v\nwant: %#v", decoded, testCase.packet)
			}
		})
	}
}

func TestPacketLiteRejectsMalformedFrames(t *testing.T) {
	valid, err := (Packet{Type: TypeSYN, MinorVersion: 1}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "bad magic",
			mutate: func(data []byte) []byte {
				data[0] = 0
				return data
			},
		},
		{
			name: "unknown packet type",
			mutate: func(data []byte) []byte {
				data[8] = 5
				return data
			},
		},
		{
			name: "truncated option value",
			mutate: func(data []byte) []byte {
				data[13] = 0xff
				return data
			},
		},
		{
			name: "trailing byte",
			mutate: func(data []byte) []byte {
				return append(data, 0)
			},
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			data := append([]byte(nil), valid...)
			if _, err := Decode(testCase.mutate(data)); err == nil {
				t.Fatal("Decode accepted malformed packet")
			}
		})
	}
}

func TestDecodePacketsKeepsIncompleteTail(t *testing.T) {
	first, err := (Packet{Type: TypePing}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	second, err := (Packet{Type: TypeData, Payload: []byte{1, 2, 3}}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	stream := append(append([]byte(nil), first...), second[:len(second)-1]...)
	packets, tail, err := DecodePackets(stream)
	if err != nil {
		t.Fatalf("decode packet stream: %v", err)
	}
	if len(packets) != 1 || packets[0].Type != TypePing {
		t.Fatalf("got %d packets, expected one PING", len(packets))
	}
	if !bytes.Equal(tail, second[:len(second)-1]) {
		t.Fatalf("incomplete tail mismatch: got %x want %x", tail, second[:len(second)-1])
	}

	packets, tail, err = DecodePackets(append(tail, second[len(second)-1]))
	if err != nil {
		t.Fatalf("decode completed packet: %v", err)
	}
	if len(packets) != 1 || packets[0].Type != TypeData || len(tail) != 0 {
		t.Fatalf("completed decode returned packets=%#v tail=%x", packets, tail)
	}
}

func TestFragmentedPacketLiteReassembles(t *testing.T) {
	want := Packet{Type: TypeData, Payload: []byte("switch-lite-packet-payload")}
	fragments, err := FragmentPacket(want, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(fragments) < 2 {
		t.Fatalf("expected multiple fragments, got %d", len(fragments))
	}

	var reassembler Reassembler
	for index, fragment := range fragments {
		got, complete, err := reassembler.Push(fragment)
		if err != nil {
			t.Fatalf("reassemble fragment %d: %v", index, err)
		}
		if index < len(fragments)-1 && complete {
			t.Fatalf("fragment %d completed the stream too early", index)
		}
		if index == len(fragments)-1 {
			if !complete {
				t.Fatal("final fragment did not complete the stream")
			}
			if !bytes.Equal(got.Payload, want.Payload) {
				t.Fatalf("reassembled payload %q, want %q", got.Payload, want.Payload)
			}
		}
	}
}

func TestLiteSignatureIsStable(t *testing.T) {
	connectionSignature := bytes.Repeat([]byte{0x42}, 16)
	first := LiteSignature("switch-access-key", connectionSignature)
	second := LitePacketSignature("switch-access-key", &Packet{Type: TypeConnect, Flags: FlagNeedACK}, connectionSignature)
	if len(first) != 16 || !bytes.Equal(first, second) {
		t.Fatalf("unexpected Lite signature output: first=%x second=%x", first, second)
	}
}

func TestNEXStreamsAndStationURL(t *testing.T) {
	settings := SwitchV1Settings()
	writer, err := NewWriterWithSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	station, err := ParseStationURL("prudps:/address=192.0.2.1;port=60091;type=2")
	if err != nil {
		t.Fatal(err)
	}
	writer.PID(PID(0x1020304050607080))
	writer.String("mii")
	if err := station.MarshalNEX(writer); err != nil {
		t.Fatal(err)
	}
	writer.Result(ErrorResult(ErrRVNotAuthenticated))
	encoded, err := writer.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	reader, err := NewReaderWithSettings(encoded, settings)
	if err != nil {
		t.Fatal(err)
	}
	if got := reader.PID(); got != PID(0x1020304050607080) {
		t.Fatalf("PID = %#x", got)
	}
	if got := reader.String(); got != "mii" {
		t.Fatalf("String = %q", got)
	}
	var decodedStation StationURL
	if err := decodedStation.UnmarshalNEX(reader); err != nil {
		t.Fatal(err)
	}
	if decodedStation.String() != station.String() || !decodedStation.IsGlobal() {
		t.Fatalf("StationURL round trip mismatch: got %q want %q", decodedStation, station)
	}
	if got := reader.Result(); got != ErrorResult(ErrRVNotAuthenticated) || got.Name() != "RendezVous::NotAuthenticated" {
		t.Fatalf("Result = %s (%#x)", got.Name(), uint32(got))
	}
	if err := reader.Err(); err != nil || reader.Remaining() != 0 {
		t.Fatalf("reader ended with err=%v and %d bytes", err, reader.Remaining())
	}
}

func TestStationURLFluentBuilder(t *testing.T) {
	station := NewStationURL("prudp").
		SetAddress("192.0.2.10").
		SetPort(60000).
		SetStreamType(3).
		SetStreamID(9).
		SetRVConnectionID(1234).
		SetPrincipalID(5678).
		SetNodeID(42).
		SetConnectionID(77).
		SetProbeRequestID(88).
		SetFastProbeResponse(true).
		SetNATMapping(NATMappingEndpointIndependent).
		SetNATFiltering(NATFilteringPortDependent).
		SetProbeRequestInitiation(true).
		SetUPnPSupport(true).
		SetNATPMPSupport(true).
		SetUseRelayServer(true).
		SetRelayServerAddress("192.0.2.20").
		SetRelayServerPort(60001).
		SetRelayAddress("192.0.2.21").
		SetRelayPort(60002).
		SetPlatformType(1).
		SetTransportProtocolType(2).
		SetNTRPA("192.168.1.20").
		SetNTRPP(5000).
		SetURI("switch-test").
		SetCustom("game", "mk8dx").
		SetPublic(true).
		SetBehindNAT(true)

	if station.AddressValue() != "192.0.2.10" || !station.IsPublic() || !station.IsBehindNAT() {
		t.Fatalf("builder produced unexpected StationURL: %s", station)
	}
	if port, err := station.Port(); err != nil || port != 60000 {
		t.Fatalf("StationURL port = %d, err=%v", port, err)
	}
	if nodeID, ok := station.NodeID(); !ok || nodeID != 42 {
		t.Fatalf("StationURL NodeID = %d, present=%t", nodeID, ok)
	}
	if pid, ok := station.PrincipalID(); !ok || pid != PID(5678) {
		t.Fatalf("StationURL PID = %d, present=%t", pid, ok)
	}
	if cid, ok := station.ConnectionID(); !ok || cid != 77 {
		t.Fatalf("StationURL CID = %d, present=%t", cid, ok)
	}
	if rvcid, ok := station.RVConnectionID(); !ok || rvcid != 1234 {
		t.Fatalf("StationURL RVCID = %d, present=%t", rvcid, ok)
	}
	if prid, ok := station.ProbeRequestID(); !ok || prid != 88 {
		t.Fatalf("StationURL PRID = %d, present=%t", prid, ok)
	}
	if !station.IsFastProbeResponseEnabled() || !station.IsProbeRequestInitiationEnabled() || !station.IsUPnPSupported() || !station.IsNATPMPSupported() || !station.IsRelayServerEnabled() {
		t.Fatal("StationURL boolean capabilities were not set")
	}
	if got, ok := station.GetCustom("game"); !ok || got != "mk8dx" {
		t.Fatalf("StationURL custom field = %q, present=%t", got, ok)
	}
	parsed, err := ParseStationURL(station.URL())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.String() != station.String() {
		t.Fatalf("StationURL round trip got %q want %q", parsed, station)
	}
	if !parsed.Equals(*station) {
		t.Fatal("StationURL round trip changed its fields")
	}
}

func TestRMCMessageRequestAndResponseRoundTrip(t *testing.T) {
	request := NewRMCRequest(0x123, 0x4567, 0x09ab, []byte{1, 2, 3, 4})
	encodedRequest, err := request.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decodedRequest, err := ParseRMCMessage(encodedRequest)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decodedRequest, request) {
		t.Fatalf("request round trip mismatch: got %#v want %#v", decodedRequest, request)
	}

	response := NewRMCSuccess(request.ProtocolID, request.CallID, request.MethodID, []byte{9, 8, 7})
	encodedResponse, err := response.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decodedResponse, err := ParseRMCMessage(encodedResponse)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decodedResponse, response) {
		t.Fatalf("response round trip mismatch: got %#v want %#v", decodedResponse, response)
	}
}

func TestRMCMessageErrorAndExtendedProtocolRoundTrip(t *testing.T) {
	request := NewRMCRequest(ProtocolRanking, 77, 12, []byte{0xaa})
	encodedRequest, err := request.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decodedRequest, err := ParseRMCMessage(encodedRequest)
	if err != nil {
		t.Fatal(err)
	}
	if decodedRequest.ProtocolID != ProtocolRanking || decodedRequest.MethodID != 12 || decodedRequest.CallID != 77 {
		t.Fatalf("extended protocol request mismatch: %#v", decodedRequest)
	}

	response := NewRMCError(ProtocolRanking, 77, uint32(ErrCoreNotImplemented))
	encodedResponse, err := response.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decodedResponse, err := ParseRMCMessage(encodedResponse)
	if err != nil {
		t.Fatal(err)
	}
	if decodedResponse.IsRequest || decodedResponse.IsSuccess || decodedResponse.CallID != 77 || decodedResponse.ErrorCode != uint32(ErrCoreNotImplemented) {
		t.Fatalf("RMC error response mismatch: %#v", decodedResponse)
	}
}

func TestSwitchNotificationEventRoundTrip(t *testing.T) {
	event := NotificationEvent{
		PID: 9001, Type: 30, Param1: 11, Param2: 22,
		Text: "event", Param3: 33,
	}
	writer := NewWriter()
	if err := EncodeStructure(writer, &event); err != nil {
		t.Fatal(err)
	}
	data, err := writer.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	reader := NewReader(data)
	var decoded NotificationEvent
	if err := DecodeStructure(reader, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := reader.Err(); err != nil || reader.Remaining() != 0 {
		t.Fatalf("reader ended with err=%v and %d bytes", err, reader.Remaining())
	}
	if decoded.PID != event.PID || decoded.Type != event.Type || decoded.Param1 != event.Param1 || decoded.Param2 != event.Param2 || decoded.Text != event.Text || decoded.Param3 != event.Param3 {
		t.Fatalf("notification round trip mismatch: %#v", decoded)
	}
}

func TestKerberosTicketAndSecureConnectRoundTrip(t *testing.T) {
	sourceKey := []byte("source account key")
	targetKey := []byte("target server key")
	sessionKey := bytes.Repeat([]byte{0x5a}, 16)
	issued := DateTimeNow()
	clientTicketBytes, err := IssueTicket(sourceKey, targetKey, 123, 456, sessionKey, issued, "switch")
	if err != nil {
		t.Fatal(err)
	}
	clientTicket, err := ParseClientTicket(clientTicketBytes, sourceKey, len(sessionKey))
	if err != nil {
		t.Fatal(err)
	}
	if clientTicket.TargetPID != 456 || !bytes.Equal(clientTicket.SessionKey, sessionKey) {
		t.Fatalf("unexpected client ticket: %#v", clientTicket)
	}

	payload, err := BuildSecureConnectPayload(clientTicket, 123, 0x7788, 0x99aa)
	if err != nil {
		t.Fatal(err)
	}
	serverTicket, connectionID, responseCheck, err := ParseSecureConnectPayload(payload, targetKey, len(sessionKey), true)
	if err != nil {
		t.Fatal(err)
	}
	if serverTicket.SourcePID != 123 || connectionID != 0x7788 || responseCheck != 0x99aa {
		t.Fatalf("unexpected secure connect data: ticket=%#v connection=%x check=%x", serverTicket, connectionID, responseCheck)
	}
}

func TestPRUDPLiteClientServerRMCCall(t *testing.T) {
	server := NewPRUDPServer()
	const testProtocolID uint16 = 0x7e
	server.Handle(uint32(testProtocolID), 1, func(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
		if len(params) != 0 {
			return nil, uint32(ErrCoreInvalidArgument)
		}
		writer := NewWriter()
		writer.Bool(true)
		response, err := writer.Bytes()
		if err != nil {
			return nil, uint32(ErrCoreException)
		}
		return response, 0
	})
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	url := "ws" + strings.TrimPrefix(httpServer.URL, "http")
	config := SwitchV1ClientConfig(url, "")
	config.MaxFragmentPayload = 256
	client, err := DialAndConnect(ctx, config)
	if err != nil {
		t.Fatalf("PRUDPLite connect: %v", err)
	}
	defer client.Close()
	response, err := client.Call(ctx, testProtocolID, 1, nil)
	if err != nil {
		t.Fatalf("RMC call: %v", err)
	}
	reader := NewReader(response.Parameters)
	if !reader.Bool() || reader.Err() != nil || reader.Remaining() != 0 {
		t.Fatalf("unexpected test response: %x", response.Parameters)
	}
	if err := client.Send(ctx, Packet{Type: TypePiaKeepalive, Flags: FlagNeedACK, PacketID: 0x2345}); err != nil {
		t.Fatalf("send Pia keepalive: %v", err)
	}
	ack, err := client.Receive(ctx)
	if err != nil {
		t.Fatalf("receive Pia keepalive ack: %v", err)
	}
	if ack.Type != TypePiaKeepalive || ack.Flags&FlagACK == 0 || ack.PacketID != 0x2345 {
		t.Fatalf("unexpected Pia keepalive ack: %#v", ack)
	}
}
