package nex

import (
	"context"
	"testing"
)

func TestNATTraversalProtocolReportsPropertiesAndProbeRequests(t *testing.T) {
	var gotPID uint64
	var mapping, filtering, rtt uint32
	var probe NATProbeRequest
	endpoint := NewEndPoint(2)
	endpoint.OnNATProperties = func(pid uint64, natMap, natFilter, millis uint32) {
		gotPID, mapping, filtering, rtt = pid, natMap, natFilter, millis
	}
	protocol := &NATTraversalProtocol{OnProbeRequest: func(_ *Session, request NATProbeRequest) { probe = request }}
	protocol.RegisterEndpoint(endpoint)
	session := &Session{PID: 123, endpoint: endpoint}

	writer := NewWriter()
	writer.Uint32(2)
	writer.Uint32(3)
	writer.Uint32(46)
	params, _ := writer.Bytes()
	if _, code := endpoint.lookup(uint32(ProtocolNATTraversal), NATMethodReportProperties)(context.Background(), session, params); code != 0 {
		t.Fatalf("ReportProperties returned %#x", code)
	}
	if gotPID != 123 || mapping != 2 || filtering != 3 || rtt != 46 || session.NATMapping != 2 || session.NATFiltering != 3 || session.NATRTTMillis != 46 {
		t.Fatalf("NAT report not retained: pid=%d map=%d filter=%d rtt=%d", gotPID, mapping, filtering, rtt)
	}

	station := StationURL{Scheme: "prudps", Params: map[string]string{"sid": "1", "port": "1234"}}
	writer = NewWriter()
	if err := writeStationURLList(writer, []StationURL{station}); err != nil {
		t.Fatal(err)
	}
	params, _ = writer.Bytes()
	if _, code := endpoint.lookup(uint32(ProtocolNATTraversal), NATMethodRequestProbeInitiation)(context.Background(), session, params); code != 0 {
		t.Fatalf("RequestProbeInitiation returned %#x", code)
	}
	if probe.Method != NATMethodRequestProbeInitiation || len(probe.Targets) != 1 || probe.Targets[0].String() != station.String() {
		t.Fatalf("probe request mismatch: %#v", probe)
	}
}
