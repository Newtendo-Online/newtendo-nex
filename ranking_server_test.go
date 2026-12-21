package nex

import (
	"context"
	"testing"
)

func TestRankingProtocolStoresAndQueriesScoresAndCommonData(t *testing.T) {
	protocol := &RankingProtocol{}
	endpoint := NewEndPoint(2)
	protocol.RegisterEndpoint(endpoint)
	upload := endpoint.lookup(uint32(ProtocolRanking), RankingMethodUploadScore)
	for _, entry := range []struct {
		id    uint64
		score uint32
	}{{101, 240}, {202, 180}} {
		writer := NewWriter()
		if err := (RankingScoreData{Category: 7, Score: entry.score}).MarshalNEX(writer); err != nil {
			t.Fatal(err)
		}
		writer.Uint64(entry.id)
		params, _ := writer.Bytes()
		if _, code := upload(context.Background(), &Session{}, params); code != 0 {
			t.Fatalf("UploadScore returned %#x", code)
		}
	}

	writer := NewWriter()
	writer.Buffer([]byte{1, 2, 3})
	writer.Uint64(101)
	params, _ := writer.Bytes()
	if _, code := endpoint.lookup(uint32(ProtocolRanking), RankingMethodUploadCommonData)(context.Background(), nil, params); code != 0 {
		t.Fatalf("UploadCommonData returned %#x", code)
	}

	writer = NewWriter()
	writer.Uint8(RankingModeGlobal)
	writer.Uint32(7)
	if err := (RankingOrderParam{Length: 10}).MarshalNEX(writer); err != nil {
		t.Fatal(err)
	}
	writer.Uint64(101)
	writer.PID(101)
	params, _ = writer.Bytes()
	data, code := endpoint.lookup(uint32(ProtocolRanking), RankingMethodGetRanking)(context.Background(), nil, params)
	if code != 0 {
		t.Fatalf("GetRanking returned %#x", code)
	}
	var result RankingResult
	if err := result.UnmarshalNEX(NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if result.TotalCount != 2 || len(result.Ranks) != 2 || result.Ranks[0].UniqueID != 101 || result.Ranks[0].Order != 1 || string(result.Ranks[0].CommonData) != string([]byte{1, 2, 3}) {
		t.Fatalf("unexpected ranking response: %#v", result)
	}
}
