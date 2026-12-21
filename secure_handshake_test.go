package nex

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPRUDPLiteSecureConnectWithKerberosTicket(t *testing.T) {
	const accessKey = "lite-access-key"
	targetKey := []byte("secure-server-target-key")
	sessionKey := bytes.Repeat([]byte{0x5a}, 16)
	const sourcePID = uint64(0x10203040)
	const targetPID = uint64(0x50607080)
	const connectionID = uint32(0x1234)
	const responseCheck = uint32(0x5678)

	ticketBytes, err := IssueTicket(
		[]byte("source-account-key"), targetKey,
		sourcePID, targetPID, sessionKey, DateTimeNow(), "switch",
	)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := ParseClientTicket(ticketBytes, []byte("source-account-key"), len(sessionKey))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := BuildSecureConnectPayload(ticket, sourcePID, connectionID, responseCheck)
	if err != nil {
		t.Fatal(err)
	}

	server := NewPRUDPServer()
	server.MinorVersion = 3
	endpoint := NewPRUDPEndPoint(2)
	endpoint.AccessKey = accessKey
	baseHandler := SecureConnectHandler(targetKey, len(sessionKey), true, time.Minute)
	connected := make(chan *Session, 1)
	endpoint.ConnectHandler = func(ctx context.Context, session *Session, data []byte) ([]byte, uint32) {
		response, result := baseHandler(ctx, session, data)
		if result == 0 {
			connected <- session
		}
		return response, result
	}
	server.BindPRUDPEndPoint(endpoint)

	httpServer := httptest.NewServer(server)
	defer httpServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := Dial(ctx, ClientConfig{
		URL:             "ws" + strings.TrimPrefix(httpServer.URL, "http"),
		SourcePort:      3,
		DestinationPort: 2,
		AccessKey:       accessKey,
		MinorVersion:    3,
		ConnectPayload:  payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("secure PRUDPLite CONNECT failed: %v", err)
	}

	select {
	case session := <-connected:
		if session.PID != sourcePID || session.ConnectionID != connectionID {
			t.Fatalf("server session identity: PID=%x CID=%x", session.PID, session.ConnectionID)
		}
	case <-ctx.Done():
		t.Fatal("server did not complete secure CONNECT")
	}

	reader := NewReader(client.ConnectResponse)
	checkBytes := reader.Buffer()
	if err := reader.Err(); err != nil || reader.Remaining() != 0 {
		t.Fatalf("invalid CONNECT response envelope: err=%v remaining=%d", reader.Err(), reader.Remaining())
	}
	checkReader := NewReader(checkBytes)
	if got := checkReader.Uint32(); got != responseCheck+1 || checkReader.Err() != nil || checkReader.Remaining() != 0 {
		t.Fatalf("CONNECT response check = %#x, want %#x; err=%v", got, responseCheck+1, checkReader.Err())
	}
}
