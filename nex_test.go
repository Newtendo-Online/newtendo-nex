package nex

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPacketAndFragmentRoundTrip(t *testing.T) {
	original := Packet{
		Type: PacketData, Flags: FlagReliable | FlagNeedACK,
		SourceType: StreamTypeRVSecure, DestType: StreamTypeRVSecure,
		SourcePort: 3, DestPort: 1, PacketID: 42,
		Payload: bytes.Repeat([]byte("switch"), 500),
	}
	fragments, err := FragmentPacket(original, 300)
	if err != nil {
		t.Fatal(err)
	}
	if len(fragments) < 2 {
		t.Fatal("expected packet to be fragmented")
	}
	var reassembler Reassembler
	for i, fragment := range fragments {
		if fragment.PacketID != original.PacketID+uint16(i) {
			t.Fatalf("fragment %d packet ID = %d, want %d", i, fragment.PacketID, original.PacketID+uint16(i))
		}
		encoded, err := fragment.MarshalBinary()
		if err != nil {
			t.Fatalf("marshal fragment %d: %v", i, err)
		}
		decoded, err := ParsePacket(encoded)
		if err != nil {
			t.Fatalf("parse fragment %d: %v", i, err)
		}
		complete, ready, err := reassembler.Push(decoded)
		if err != nil {
			t.Fatalf("reassemble fragment %d: %v", i, err)
		}
		if i == len(fragments)-1 {
			if !ready || !bytes.Equal(complete.Payload, original.Payload) {
				t.Fatal("reassembled payload differs from original")
			}
		} else if ready {
			t.Fatal("fragment sequence completed too early")
		}
	}
}

func TestDefaultClientUsesSwitchProfile(t *testing.T) {
	config := DefaultClientConfig("wss://service.example.test", "switch-key")
	if config.SourceType != StreamTypeRVSecure || config.DestinationType != StreamTypeRVSecure {
		t.Fatalf("stream types = %d/%d, want RVSecure", config.SourceType, config.DestinationType)
	}
	if config.Settings.NEXVersion != 40000 {
		t.Fatalf("NEX version = %d, want 40000", config.Settings.NEXVersion)
	}
}

func TestNEXStreamAndRMC(t *testing.T) {
	writer := NewStreamOut()
	writer.String("Switch")
	writer.PID(PID(0x12345678))
	encoded, err := writer.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	reader := NewStreamIn(encoded)
	if got := reader.String(); got != "Switch" {
		t.Fatalf("String() = %q", got)
	}
	if got := reader.PID(); got != PID(0x12345678) {
		t.Fatalf("PID() = %d", got)
	}
	if err := reader.Err(); err != nil || reader.Remaining() != 0 {
		t.Fatalf("reader ended with err=%v remaining=%d", err, reader.Remaining())
	}

	request, err := NewRMCRequest(DefaultSettings(), ProtocolRanking, 3, 17, encoded)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := request.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRMCMessage(DefaultSettings(), wire)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Mode != RMCModeRequest || parsed.Protocol != ProtocolRanking || parsed.CallID != 17 || parsed.Method != 3 || !bytes.Equal(parsed.Body, encoded) {
		t.Fatalf("RMC round-trip mismatch: %#v", parsed)
	}

	response, err := NewRMCResponse(DefaultSettings(), ProtocolRanking, 3, 17, []byte("rank"))
	if err != nil {
		t.Fatal(err)
	}
	responseWire, err := response.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsedResponse, err := ParseRMCMessage(DefaultSettings(), responseWire)
	if err != nil {
		t.Fatal(err)
	}
	if parsedResponse.Mode != RMCModeResponse || parsedResponse.Result != -1 || string(parsedResponse.Body) != "rank" {
		t.Fatalf("RMC success response round-trip mismatch: %#v", parsedResponse)
	}

	failure, err := NewRMCError(DefaultSettings(), ProtocolRanking, 3, 17, uint32(ErrCoreNotImplemented))
	if err != nil {
		t.Fatal(err)
	}
	failureWire, err := failure.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsedFailure, err := ParseRMCMessage(DefaultSettings(), failureWire)
	if err != nil {
		t.Fatal(err)
	}
	if parsedFailure.Mode != RMCModeResponse || parsedFailure.Result != int64(ErrCoreNotImplemented) || parsedFailure.CallID != 17 {
		t.Fatalf("RMC error response round-trip mismatch: %#v", parsedFailure)
	}
}

func TestKerberosTicketRoundTrip(t *testing.T) {
	sourceKey := []byte("source authentication key")
	targetKey := []byte("target service key")
	sessionKey := bytes.Repeat([]byte{0x5a}, 16)
	issued := DateTimeFromTime(time.Now().UTC())
	data, err := IssueTicket(sourceKey, targetKey, 123, 456, sessionKey, issued, "switch")
	if err != nil {
		t.Fatal(err)
	}
	clientTicket, err := ParseClientTicket(data, sourceKey, len(sessionKey))
	if err != nil {
		t.Fatal(err)
	}
	if clientTicket.TargetPID != 456 || !bytes.Equal(clientTicket.SessionKey, sessionKey) {
		t.Fatalf("client ticket mismatch: %#v", clientTicket)
	}
	inner, err := OpenInternalTicket(clientTicket.Internal, targetKey, len(sessionKey), true)
	if err != nil {
		t.Fatal(err)
	}
	if inner.SourcePID != 123 || !bytes.Equal(inner.SessionKey, sessionKey) || !inner.Fresh(time.Now().UTC(), time.Minute) {
		t.Fatalf("server ticket mismatch: %#v", inner)
	}
}

func TestSettingsProfileControlsKerberos(t *testing.T) {
	settings := NewSettings("service-key", 40601)
	if settings.PIDSize != 8 || settings.AccessKey != "service-key" || settings.NEXVersion != 40601 || !settings.StructHeader {
		t.Fatalf("unexpected default profile: %#v", settings)
	}
	if settings.FragmentSize <= 0 || settings.KeySize != 32 || settings.KeyDerivation != KeyDerivationNew || settings.TicketVersion != 1 {
		t.Fatalf("unexpected Switch ticket settings: %#v", settings)
	}

	password := []byte("password")
	got, err := settings.DeriveKey(password, 1234)
	if err != nil {
		t.Fatal(err)
	}
	want, err := DeriveKeyNew(password, 1234, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("settings-selected key derivation returned a different key")
	}

	targetKey := []byte("target ticket key")
	ticketBytes, sessionKey, err := IssueTicketWithSettings(
		settings,
		[]byte("source key"),
		targetKey,
		1234,
		5678,
		DateTimeFromTime(time.Now().UTC()),
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessionKey) != int(settings.KeySize) {
		t.Fatalf("session key length = %d, want %d", len(sessionKey), settings.KeySize)
	}
	clientTicket, err := ParseClientTicketWithSettings(settings, ticketBytes, []byte("source key"))
	if err != nil {
		t.Fatal(err)
	}
	serverTicket, err := OpenInternalTicketWithSettings(settings, clientTicket.Internal, targetKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(serverTicket.SessionKey, sessionKey) {
		t.Fatal("ticket did not preserve the generated session key")
	}
}

type ticketGrantingTestInvoker struct {
	response RMCMessage
	params   []byte
	protocol uint16
	method   uint32
}

func (invoker *ticketGrantingTestInvoker) Call(_ context.Context, protocol uint16, method uint32, params []byte) (RMCMessage, error) {
	invoker.params = append([]byte(nil), params...)
	invoker.protocol = protocol
	invoker.method = method
	return invoker.response, nil
}

func TestTicketGrantingSwitchCustomDataRoundTrip(t *testing.T) {
	settings := NewSettings("switch-key", 40000)
	authInfo := AuthenticationInfo{
		Token: "switch-id-token", NGSVersion: 4,
		TokenType: AuthenticationTokenTypeSwitch, ServerVersion: 0,
	}
	holder, err := AuthenticationInfoHolder(settings, authInfo)
	if err != nil {
		t.Fatal(err)
	}

	connectionData := RVConnectionData{
		StationURL:        *NewStationURL("prudps").SetAddress("127.0.0.1").SetPort(60000),
		SpecialStationURL: *NewStationURL("prudps").SetAddress("127.0.0.1").SetPort(60001),
		CurrentUTC:        DateTimeFromTime(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)),
	}
	writer, err := NewStreamOutWithSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	writer.Result(0)
	writer.PID(1234)
	writer.Buffer([]byte("ticket"))
	if err := connectionData.MarshalNEX(writer); err != nil {
		t.Fatal(err)
	}
	writer.String("switch-server-build")
	writer.String("deadbeef")
	body, err := writer.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	response, err := NewRMCResponse(settings, ProtocolTicketGranting, TicketGrantingValidateAndRequestTicketWithCustomData, 1, body)
	if err != nil {
		t.Fatal(err)
	}
	invoker := &ticketGrantingTestInvoker{response: response}
	client := NewTicketGrantingClientWithSettings(invoker, settings)
	result, err := client.ValidateAndRequestTicketWithCustomData(context.Background(), "1234", holder)
	if err != nil {
		t.Fatal(err)
	}
	if result.PrincipalID != 1234 || string(result.Ticket) != "ticket" || result.SourceKey != "deadbeef" {
		t.Fatalf("unexpected ticket-granting result: %#v", result)
	}
	if invoker.protocol != ProtocolTicketGranting || invoker.method != TicketGrantingValidateAndRequestTicketWithCustomData {
		t.Fatalf("called protocol/method %x/%x", invoker.protocol, invoker.method)
	}
	requestReader, err := NewStreamInWithSettings(invoker.params, settings)
	if err != nil {
		t.Fatal(err)
	}
	if got := requestReader.String(); got != "1234" {
		t.Fatalf("request username = %q", got)
	}
	var decodedHolder DataHolder
	if err := decodedHolder.UnmarshalNEX(requestReader); err != nil {
		t.Fatal(err)
	}
	decodedAuthInfo, err := DecodeAuthenticationInfo(settings, decodedHolder)
	if err != nil {
		t.Fatal(err)
	}
	if decodedAuthInfo.Token != authInfo.Token || decodedAuthInfo.NGSVersion != 4 || decodedAuthInfo.TokenType != AuthenticationTokenTypeSwitch {
		t.Fatalf("authentication info round trip mismatch: %#v", decodedAuthInfo)
	}
}

func TestWebSocketPRUDPLiteRMCFlow(t *testing.T) {
	server := NewPRUDPServer()
	server.AddEndpoint(1, "switch-key").Handle(ProtocolUtility, 7, func(_ *Session, params []byte) ([]byte, uint32) {
		return append([]byte("reply:"), params...), 0
	})
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()

	config := DefaultClientConfig("ws"+strings.TrimPrefix(httpServer.URL, "http"), "switch-key")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client, err := DialAndConnect(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if got := client.conn.Subprotocol(); got != "NEX" {
		t.Fatalf("WebSocket subprotocol = %q, want NEX", got)
	}
	response, err := client.Call(ctx, ProtocolUtility, 7, []byte("ok"))
	if err != nil {
		t.Fatal(err)
	}
	if response.Mode != RMCModeResponse || response.Result != -1 || string(response.Body) != "reply:ok" {
		t.Fatalf("unexpected RMC response: %#v", response)
	}
}
