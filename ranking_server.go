package nex

import (
	"context"
	"sort"
	"sync"
	"time"
)

// RankingProtocol is a thread-safe in-memory implementation of the common
// Ranking service. It is suitable for development and small deployments; game
// servers that need persistence can implement their own Protocol handlers.
type RankingProtocol struct {
	mu     sync.RWMutex
	scores map[uint64]map[uint32]RankingScoreData
	common map[uint64]Buffer
}

func (*RankingProtocol) ID() uint16 { return ProtocolRanking }

func (protocol *RankingProtocol) RegisterEndpoint(endpoint *EndPoint) {
	if endpoint == nil {
		return
	}
	protocol.ensureMaps()
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodUploadScore, protocol.uploadScore)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodDeleteScore, protocol.deleteScore)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodDeleteAllScores, protocol.deleteAllScores)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodUploadCommonData, protocol.uploadCommonData)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodDeleteCommonData, protocol.deleteCommonData)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodGetCommonData, protocol.getCommonData)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodChangeAttributes, protocol.changeAttributes)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodChangeAllAttributes, protocol.changeAllAttributes)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodGetRanking, protocol.getRanking)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodGetApproxOrder, protocol.getApproxOrder)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodGetStats, protocol.getStats)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodGetRankingByPIDList, protocol.getRankingByPIDList)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodGetRankingByUniqueIDList, protocol.getRankingByUniqueIDList)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodGetCachedTopXRanking, protocol.getCachedTopXRanking)
	endpoint.Handle(uint32(ProtocolRanking), RankingMethodGetCachedTopXRankings, protocol.getCachedTopXRankings)
}

func (protocol *RankingProtocol) ensureMaps() {
	protocol.mu.Lock()
	if protocol.scores == nil {
		protocol.scores = make(map[uint64]map[uint32]RankingScoreData)
	}
	if protocol.common == nil {
		protocol.common = make(map[uint64]Buffer)
	}
	protocol.mu.Unlock()
}

func (protocol *RankingProtocol) uploadScore(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	var score RankingScoreData
	if err := score.UnmarshalNEX(reader); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	uniqueID := reader.Uint64()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.mu.Lock()
	if protocol.scores[uniqueID] == nil {
		protocol.scores[uniqueID] = make(map[uint32]RankingScoreData)
	}
	protocol.scores[uniqueID][score.Category] = score
	protocol.mu.Unlock()
	return nil, 0
}

func (protocol *RankingProtocol) deleteScore(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	category, uniqueID := reader.Uint32(), reader.Uint64()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.mu.Lock()
	delete(protocol.scores[uniqueID], category)
	protocol.mu.Unlock()
	return nil, 0
}

func (protocol *RankingProtocol) deleteAllScores(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	uniqueID := reader.Uint64()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.mu.Lock()
	delete(protocol.scores, uniqueID)
	protocol.mu.Unlock()
	return nil, 0
}

func (protocol *RankingProtocol) uploadCommonData(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	data := append(Buffer(nil), reader.Buffer()...)
	uniqueID := reader.Uint64()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.mu.Lock()
	protocol.common[uniqueID] = data
	protocol.mu.Unlock()
	return nil, 0
}

func (protocol *RankingProtocol) deleteCommonData(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	uniqueID := reader.Uint64()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.mu.Lock()
	delete(protocol.common, uniqueID)
	protocol.mu.Unlock()
	return nil, 0
}

func (protocol *RankingProtocol) getCommonData(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	uniqueID := reader.Uint64()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.mu.RLock()
	data := append(Buffer(nil), protocol.common[uniqueID]...)
	protocol.mu.RUnlock()
	writer := NewWriter()
	writer.Buffer(data)
	return rankingBytes(writer)
}

func (protocol *RankingProtocol) changeAttributes(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	category := reader.Uint32()
	var change RankingChangeAttributesParam
	if err := change.UnmarshalNEX(reader); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	uniqueID := reader.Uint64()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.applyChange(uniqueID, &category, change)
	return nil, 0
}

func (protocol *RankingProtocol) changeAllAttributes(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	var change RankingChangeAttributesParam
	if err := change.UnmarshalNEX(reader); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	uniqueID := reader.Uint64()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	protocol.applyChange(uniqueID, nil, change)
	return nil, 0
}

func (protocol *RankingProtocol) applyChange(uniqueID uint64, category *uint32, change RankingChangeAttributesParam) {
	protocol.mu.Lock()
	defer protocol.mu.Unlock()
	for key, score := range protocol.scores[uniqueID] {
		if category != nil && key != *category {
			continue
		}
		if change.ModificationFlag&1 != 0 {
			score.Groups = append([]uint8(nil), change.Groups...)
		}
		if change.ModificationFlag&2 != 0 {
			score.Param = change.Param
		}
		protocol.scores[uniqueID][key] = score
	}
}

func (protocol *RankingProtocol) getRanking(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	mode, category := reader.Uint8(), reader.Uint32()
	var order RankingOrderParam
	if err := order.UnmarshalNEX(reader); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	_ = reader.Uint64() // caller's unique ID is included for service compatibility
	principal := reader.PID()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	result := protocol.query(category, mode, principal, order, nil)
	return encodeRankingResult(result)
}

func (protocol *RankingProtocol) getRankingByPIDList(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	pids, err := ReadList(reader, func(reader *Reader) (PID, error) { return reader.PID(), reader.Err() })
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	mode, category := reader.Uint8(), reader.Uint32()
	var order RankingOrderParam
	if err := order.UnmarshalNEX(reader); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	_ = reader.Uint64()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	allowed := make(map[uint64]struct{}, len(pids))
	for _, pid := range pids {
		allowed[uint64(pid)] = struct{}{}
	}
	return encodeRankingResult(protocol.query(category, mode, 0, order, allowed))
}

func (protocol *RankingProtocol) getRankingByUniqueIDList(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	ids, err := ReadList(reader, func(reader *Reader) (uint64, error) { return reader.Uint64(), reader.Err() })
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	mode, category := reader.Uint8(), reader.Uint32()
	var order RankingOrderParam
	if err := order.UnmarshalNEX(reader); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	_ = reader.Uint64()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	allowed := make(map[uint64]struct{}, len(ids))
	for _, id := range ids {
		allowed[id] = struct{}{}
	}
	return encodeRankingResult(protocol.query(category, mode, 0, order, allowed))
}

func (protocol *RankingProtocol) query(category uint32, mode uint8, principal PID, order RankingOrderParam, allowed map[uint64]struct{}) RankingResult {
	protocol.mu.RLock()
	rows := make([]RankingRankData, 0)
	for uniqueID, categories := range protocol.scores {
		score, ok := categories[category]
		if !ok {
			continue
		}
		if allowed != nil {
			if _, ok := allowed[uniqueID]; !ok {
				continue
			}
		}
		if mode == RankingModeOwnOnly && uniqueID != uint64(principal) {
			continue
		}
		rows = append(rows, RankingRankData{PrincipalID: PID(uniqueID), UniqueID: uniqueID, Category: category, Score: score.Score, Groups: append([]uint8(nil), score.Groups...), Param: score.Param, CommonData: append(Buffer(nil), protocol.common[uniqueID]...)})
	}
	protocol.mu.RUnlock()
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Score == rows[j].Score {
			return rows[i].UniqueID < rows[j].UniqueID
		}
		return rows[i].Score > rows[j].Score
	})
	for index := range rows {
		rows[index].Order = uint32(index + 1)
	}
	total := uint32(len(rows))
	start := min(int(order.Offset), len(rows))
	end := len(rows)
	if order.Length > 0 && start+int(order.Length) < end {
		end = start + int(order.Length)
	}
	return RankingResult{Ranks: rows[start:end], TotalCount: total, SinceTime: DateTimeNow()}
}

func (protocol *RankingProtocol) getApproxOrder(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	category := reader.Uint32()
	var order RankingOrderParam
	if err := order.UnmarshalNEX(reader); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	score := reader.Uint32()
	_ = reader.Uint64()
	principal := reader.PID()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	result := protocol.query(category, RankingModeGlobal, principal, RankingOrderParam{}, nil)
	position := uint32(1)
	for _, row := range result.Ranks {
		if row.Score > score || row.Score == score && row.UniqueID < uint64(principal) {
			position++
		}
	}
	writer := NewWriter()
	writer.Uint32(position)
	return rankingBytes(writer)
}

func (protocol *RankingProtocol) getStats(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	category := reader.Uint32()
	var order RankingOrderParam
	if err := order.UnmarshalNEX(reader); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	flags := reader.Uint32()
	if reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	result := protocol.query(category, RankingModeGlobal, 0, RankingOrderParam{}, nil)
	values := make([]float64, 0, 5)
	if len(result.Ranks) > 0 {
		var sum uint64
		minimum, maximum := result.Ranks[0].Score, result.Ranks[0].Score
		for _, row := range result.Ranks {
			sum += uint64(row.Score)
			minimum = min(minimum, row.Score)
			maximum = max(maximum, row.Score)
		}
		for _, bit := range []uint32{RankingStatsCount, RankingStatsSum, RankingStatsLowest, RankingStatsHighest, RankingStatsAverage} {
			if flags&bit == 0 {
				continue
			}
			switch bit {
			case RankingStatsCount:
				values = append(values, float64(len(result.Ranks)))
			case RankingStatsSum:
				values = append(values, float64(sum))
			case RankingStatsLowest:
				values = append(values, float64(minimum))
			case RankingStatsHighest:
				values = append(values, float64(maximum))
			case RankingStatsAverage:
				values = append(values, float64(sum)/float64(len(result.Ranks)))
			}
		}
	}
	writer := NewWriter()
	if err := (RankingStats{Values: values}).MarshalNEX(writer); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return rankingBytes(writer)
}

func (protocol *RankingProtocol) getCachedTopXRanking(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	category := reader.Uint32()
	var order RankingOrderParam
	if err := order.UnmarshalNEX(reader); err != nil || reader.Err() != nil || reader.Remaining() != 0 {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	result := newRankingCache(protocol.query(category, RankingModeGlobal, 0, order, nil), order.Length)
	return marshalRanking(&result)
}

func (protocol *RankingProtocol) getCachedTopXRankings(_ context.Context, _ *Session, params []byte) ([]byte, uint32) {
	reader := NewReader(params)
	categories, err := ReadList(reader, func(reader *Reader) (uint32, error) { return reader.Uint32(), reader.Err() })
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	orders, err := ReadList(reader, func(reader *Reader) (RankingOrderParam, error) {
		var order RankingOrderParam
		err := order.UnmarshalNEX(reader)
		return order, err
	})
	if err != nil || reader.Err() != nil || reader.Remaining() != 0 || len(categories) != len(orders) {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	results := make([]RankingCachedResult, len(categories))
	for index, category := range categories {
		results[index] = newRankingCache(protocol.query(category, RankingModeGlobal, 0, orders[index], nil), orders[index].Length)
	}
	writer := NewWriter()
	err = WriteList(writer, results, func(writer *Writer, result RankingCachedResult) error { return result.MarshalNEX(writer) })
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return rankingBytes(writer)
}

func newRankingCache(result RankingResult, length uint8) RankingCachedResult {
	created := DateTimeNow()
	return RankingCachedResult{
		RankingResult: result,
		CreatedTime:   created,
		ExpiredTime:   DateTimeFromTime(created.Time().Add(5 * time.Minute)),
		MaxLength:     length,
	}
}

func encodeRankingResult(result RankingResult) ([]byte, uint32) { return marshalRanking(&result) }
func marshalRanking(value StructureCodec) ([]byte, uint32) {
	writer := NewWriter()
	if err := EncodeStructure(writer, value); err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return rankingBytes(writer)
}
func rankingBytes(writer *Writer) ([]byte, uint32) {
	data, err := writer.Bytes()
	if err != nil {
		return nil, uint32(ErrCoreInvalidArgument)
	}
	return data, 0
}
