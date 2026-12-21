package nex

import (
	"context"
	"errors"
)

// Ranking protocol method IDs. Title-specific extensions use separate IDs.
const (
	RankingMethodUploadScore uint32 = iota + 1
	RankingMethodDeleteScore
	RankingMethodDeleteAllScores
	RankingMethodUploadCommonData
	RankingMethodDeleteCommonData
	RankingMethodGetCommonData
	RankingMethodChangeAttributes
	RankingMethodChangeAllAttributes
	RankingMethodGetRanking
	RankingMethodGetApproxOrder
	RankingMethodGetStats
	RankingMethodGetRankingByPIDList
	RankingMethodGetRankingByUniqueIDList
	RankingMethodGetCachedTopXRanking
	RankingMethodGetCachedTopXRankings
)

const (
	RankingModeGlobal uint8 = iota
	RankingModeAroundPrincipal
	RankingModeOwnOnly uint8 = 4
)

const (
	RankingStatsCount uint32 = 1 << iota
	RankingStatsSum
	RankingStatsLowest
	RankingStatsHighest
	RankingStatsAverage
)

// RankingOrderParam filters and pages a ranking query.
type RankingOrderParam struct {
	OrderCalculation uint8
	GroupIndex       uint8
	GroupNum         uint8
	TimeScope        uint8
	Offset           uint32
	Length           uint8
}

func (RankingOrderParam) MaxVersion(Settings) uint8 { return 0 }
func (value RankingOrderParam) SaveNEX(writer *Writer, _ uint8) error {
	writer.Uint8(value.OrderCalculation)
	writer.Uint8(value.GroupIndex)
	writer.Uint8(value.GroupNum)
	writer.Uint8(value.TimeScope)
	writer.Uint32(value.Offset)
	writer.Uint8(value.Length)
	return writer.Err()
}
func (value *RankingOrderParam) LoadNEX(reader *Reader, _ uint8) error {
	value.OrderCalculation = reader.Uint8()
	value.GroupIndex = reader.Uint8()
	value.GroupNum = reader.Uint8()
	value.TimeScope = reader.Uint8()
	value.Offset = reader.Uint32()
	value.Length = reader.Uint8()
	return reader.Err()
}
func (value RankingOrderParam) MarshalNEX(writer *Writer) error {
	return EncodeStructure(writer, &value)
}
func (value *RankingOrderParam) UnmarshalNEX(reader *Reader) error {
	return DecodeStructure(reader, value)
}

// RankingScoreData is the common score upload structure.
type RankingScoreData struct {
	Category   uint32
	Score      uint32
	OrderBy    uint8
	UpdateMode uint8
	Groups     []uint8
	Param      uint64
}

func (RankingScoreData) MaxVersion(Settings) uint8 { return 0 }
func (value RankingScoreData) SaveNEX(writer *Writer, _ uint8) error {
	writer.Uint32(value.Category)
	writer.Uint32(value.Score)
	writer.Uint8(value.OrderBy)
	writer.Uint8(value.UpdateMode)
	if err := writeUint8List(writer, value.Groups); err != nil {
		return err
	}
	writer.Uint64(value.Param)
	return writer.Err()
}
func (value *RankingScoreData) LoadNEX(reader *Reader, _ uint8) error {
	value.Category = reader.Uint32()
	value.Score = reader.Uint32()
	value.OrderBy = reader.Uint8()
	value.UpdateMode = reader.Uint8()
	groups, err := readUint8List(reader)
	if err != nil {
		return err
	}
	value.Groups = groups
	value.Param = reader.Uint64()
	return reader.Err()
}
func (value RankingScoreData) MarshalNEX(writer *Writer) error {
	return EncodeStructure(writer, &value)
}
func (value *RankingScoreData) UnmarshalNEX(reader *Reader) error {
	return DecodeStructure(reader, value)
}

// RankingChangeAttributesParam updates groups and the opaque ranking parameter.
type RankingChangeAttributesParam struct {
	ModificationFlag uint8
	Groups           []uint8
	Param            uint64
}

func (RankingChangeAttributesParam) MaxVersion(Settings) uint8 { return 0 }
func (value RankingChangeAttributesParam) SaveNEX(writer *Writer, _ uint8) error {
	writer.Uint8(value.ModificationFlag)
	if err := writeUint8List(writer, value.Groups); err != nil {
		return err
	}
	writer.Uint64(value.Param)
	return writer.Err()
}
func (value *RankingChangeAttributesParam) LoadNEX(reader *Reader, _ uint8) error {
	value.ModificationFlag = reader.Uint8()
	groups, err := readUint8List(reader)
	if err != nil {
		return err
	}
	value.Groups = groups
	value.Param = reader.Uint64()
	return reader.Err()
}
func (value RankingChangeAttributesParam) MarshalNEX(writer *Writer) error {
	return EncodeStructure(writer, &value)
}
func (value *RankingChangeAttributesParam) UnmarshalNEX(reader *Reader) error {
	return DecodeStructure(reader, value)
}

// RankingRankData is one leaderboard row.
type RankingRankData struct {
	PrincipalID PID
	UniqueID    uint64
	Order       uint32
	Category    uint32
	Score       uint32
	Groups      []uint8
	Param       uint64
	CommonData  Buffer
}

func (RankingRankData) MaxVersion(Settings) uint8 { return 0 }
func (value RankingRankData) SaveNEX(writer *Writer, _ uint8) error {
	writer.PID(value.PrincipalID)
	writer.Uint64(value.UniqueID)
	writer.Uint32(value.Order)
	writer.Uint32(value.Category)
	writer.Uint32(value.Score)
	if err := writeUint8List(writer, value.Groups); err != nil {
		return err
	}
	writer.Uint64(value.Param)
	writer.Buffer(value.CommonData)
	return writer.Err()
}
func (value *RankingRankData) LoadNEX(reader *Reader, _ uint8) error {
	value.PrincipalID = reader.PID()
	value.UniqueID = reader.Uint64()
	value.Order = reader.Uint32()
	value.Category = reader.Uint32()
	value.Score = reader.Uint32()
	groups, err := readUint8List(reader)
	if err != nil {
		return err
	}
	value.Groups = groups
	value.Param = reader.Uint64()
	value.CommonData = Buffer(reader.Buffer())
	return reader.Err()
}
func (value RankingRankData) MarshalNEX(writer *Writer) error { return EncodeStructure(writer, &value) }
func (value *RankingRankData) UnmarshalNEX(reader *Reader) error {
	return DecodeStructure(reader, value)
}

// RankingResult contains the requested rows and total server entry count.
type RankingResult struct {
	Ranks      []RankingRankData
	TotalCount uint32
	SinceTime  DateTime
}

func (RankingResult) MaxVersion(Settings) uint8 { return 0 }
func (value RankingResult) SaveNEX(writer *Writer, _ uint8) error {
	if err := WriteList(writer, value.Ranks, func(writer *Writer, rank RankingRankData) error {
		return rank.MarshalNEX(writer)
	}); err != nil {
		return err
	}
	writer.Uint32(value.TotalCount)
	writer.Uint64(uint64(value.SinceTime))
	return writer.Err()
}
func (value *RankingResult) LoadNEX(reader *Reader, _ uint8) error {
	ranks, err := ReadList(reader, func(reader *Reader) (RankingRankData, error) {
		var rank RankingRankData
		return rank, rank.UnmarshalNEX(reader)
	})
	if err != nil {
		return err
	}
	value.Ranks = ranks
	value.TotalCount = reader.Uint32()
	value.SinceTime = DateTime(reader.Uint64())
	return reader.Err()
}
func (value RankingResult) MarshalNEX(writer *Writer) error    { return EncodeStructure(writer, &value) }
func (value *RankingResult) UnmarshalNEX(reader *Reader) error { return DecodeStructure(reader, value) }

// RankingCachedResult adds the cache lifetime metadata to a ranking result.
type RankingCachedResult struct {
	RankingResult
	CreatedTime DateTime
	ExpiredTime DateTime
	MaxLength   uint8
}

func (RankingCachedResult) MaxVersion(Settings) uint8 { return 0 }
func (value RankingCachedResult) SaveNEX(writer *Writer, _ uint8) error {
	if err := EncodeStructure(writer, &value.RankingResult); err != nil {
		return err
	}
	writer.Uint64(uint64(value.CreatedTime))
	writer.Uint64(uint64(value.ExpiredTime))
	writer.Uint8(value.MaxLength)
	return writer.Err()
}
func (value *RankingCachedResult) LoadNEX(reader *Reader, _ uint8) error {
	if err := DecodeStructure(reader, &value.RankingResult); err != nil {
		return err
	}
	value.CreatedTime = DateTime(reader.Uint64())
	value.ExpiredTime = DateTime(reader.Uint64())
	value.MaxLength = reader.Uint8()
	return reader.Err()
}
func (value RankingCachedResult) MarshalNEX(writer *Writer) error {
	return EncodeStructure(writer, &value)
}
func (value *RankingCachedResult) UnmarshalNEX(reader *Reader) error {
	return DecodeStructure(reader, value)
}

// RankingStats contains the five standard aggregate statistics.
type RankingStats struct{ Values []float64 }

func (RankingStats) MaxVersion(Settings) uint8 { return 0 }
func (value RankingStats) SaveNEX(writer *Writer, _ uint8) error {
	return WriteList(writer, value.Values, func(writer *Writer, statistic float64) error {
		writer.Float64(statistic)
		return writer.Err()
	})
}
func (value *RankingStats) LoadNEX(reader *Reader, _ uint8) error {
	values, err := ReadList(reader, func(reader *Reader) (float64, error) {
		value := reader.Float64()
		return value, reader.Err()
	})
	value.Values = values
	return err
}
func (value RankingStats) MarshalNEX(writer *Writer) error    { return EncodeStructure(writer, &value) }
func (value *RankingStats) UnmarshalNEX(reader *Reader) error { return DecodeStructure(reader, value) }

// RankingClient provides typed access to the common Ranking protocol.
type RankingClient struct{ ProtocolClient }

// NewRankingClient creates a Ranking protocol client.
func NewRankingClient(invoker RMCInvoker) *RankingClient {
	return &RankingClient{ProtocolClient{Invoker: invoker, ProtocolID: ProtocolRanking}}
}

func (client *RankingClient) UploadScore(ctx context.Context, score RankingScoreData, uniqueID uint64) error {
	return client.noResult(ctx, RankingMethodUploadScore, func(writer *Writer) error {
		if err := score.MarshalNEX(writer); err != nil {
			return err
		}
		writer.Uint64(uniqueID)
		return writer.Err()
	})
}

func (client *RankingClient) DeleteScore(ctx context.Context, category uint32, uniqueID uint64) error {
	return client.noResult(ctx, RankingMethodDeleteScore, func(writer *Writer) error {
		writer.Uint32(category)
		writer.Uint64(uniqueID)
		return writer.Err()
	})
}

func (client *RankingClient) DeleteAllScores(ctx context.Context, uniqueID uint64) error {
	return client.noResult(ctx, RankingMethodDeleteAllScores, func(writer *Writer) error {
		writer.Uint64(uniqueID)
		return writer.Err()
	})
}

func (client *RankingClient) UploadCommonData(ctx context.Context, commonData []byte, uniqueID uint64) error {
	return client.noResult(ctx, RankingMethodUploadCommonData, func(writer *Writer) error {
		writer.Buffer(commonData)
		writer.Uint64(uniqueID)
		return writer.Err()
	})
}

func (client *RankingClient) DeleteCommonData(ctx context.Context, uniqueID uint64) error {
	return client.noResult(ctx, RankingMethodDeleteCommonData, func(writer *Writer) error {
		writer.Uint64(uniqueID)
		return writer.Err()
	})
}

func (client *RankingClient) GetCommonData(ctx context.Context, uniqueID uint64) ([]byte, error) {
	data, err := client.parameters(ctx, RankingMethodGetCommonData, func(writer *Writer) error {
		writer.Uint64(uniqueID)
		return writer.Err()
	})
	if err != nil {
		return nil, err
	}
	reader := NewReader(data)
	result := reader.Buffer()
	if err := reader.Err(); err != nil {
		return nil, err
	}
	if reader.Remaining() != 0 {
		return nil, errors.New("nex: GetCommonData response has trailing bytes")
	}
	return result, nil
}

func (client *RankingClient) ChangeAttributes(ctx context.Context, category uint32, change RankingChangeAttributesParam, uniqueID uint64) error {
	return client.noResult(ctx, RankingMethodChangeAttributes, func(writer *Writer) error {
		writer.Uint32(category)
		if err := change.MarshalNEX(writer); err != nil {
			return err
		}
		writer.Uint64(uniqueID)
		return writer.Err()
	})
}

func (client *RankingClient) ChangeAllAttributes(ctx context.Context, change RankingChangeAttributesParam, uniqueID uint64) error {
	return client.noResult(ctx, RankingMethodChangeAllAttributes, func(writer *Writer) error {
		if err := change.MarshalNEX(writer); err != nil {
			return err
		}
		writer.Uint64(uniqueID)
		return writer.Err()
	})
}

func (client *RankingClient) GetRanking(ctx context.Context, mode uint8, category uint32, order RankingOrderParam, uniqueID uint64, principalID PID) (RankingResult, error) {
	data, err := client.parameters(ctx, RankingMethodGetRanking, func(writer *Writer) error {
		writer.Uint8(mode)
		writer.Uint32(category)
		if err := order.MarshalNEX(writer); err != nil {
			return err
		}
		writer.Uint64(uniqueID)
		writer.PID(principalID)
		return writer.Err()
	})
	if err != nil {
		return RankingResult{}, err
	}
	var result RankingResult
	err = decodeMethodResponse(data, result.UnmarshalNEX)
	return result, err
}

func (client *RankingClient) GetApproxOrder(ctx context.Context, category uint32, order RankingOrderParam, score uint32, uniqueID uint64, principalID PID) (uint32, error) {
	data, err := client.parameters(ctx, RankingMethodGetApproxOrder, func(writer *Writer) error {
		writer.Uint32(category)
		if err := order.MarshalNEX(writer); err != nil {
			return err
		}
		writer.Uint32(score)
		writer.Uint64(uniqueID)
		writer.PID(principalID)
		return writer.Err()
	})
	if err != nil {
		return 0, err
	}
	var result uint32
	err = decodeMethodResponse(data, func(reader *Reader) error {
		result = reader.Uint32()
		return reader.Err()
	})
	return result, err
}

func (client *RankingClient) GetStats(ctx context.Context, category uint32, order RankingOrderParam, flags uint32) (RankingStats, error) {
	data, err := client.parameters(ctx, RankingMethodGetStats, func(writer *Writer) error {
		writer.Uint32(category)
		if err := order.MarshalNEX(writer); err != nil {
			return err
		}
		writer.Uint32(flags)
		return writer.Err()
	})
	if err != nil {
		return RankingStats{}, err
	}
	var result RankingStats
	err = decodeMethodResponse(data, result.UnmarshalNEX)
	return result, err
}

func (client *RankingClient) GetRankingByPIDList(ctx context.Context, pids []PID, mode uint8, category uint32, order RankingOrderParam, uniqueID uint64) (RankingResult, error) {
	data, err := client.parameters(ctx, RankingMethodGetRankingByPIDList, func(writer *Writer) error {
		if err := WriteList(writer, pids, func(writer *Writer, pid PID) error {
			writer.PID(pid)
			return writer.Err()
		}); err != nil {
			return err
		}
		writer.Uint8(mode)
		writer.Uint32(category)
		if err := order.MarshalNEX(writer); err != nil {
			return err
		}
		writer.Uint64(uniqueID)
		return writer.Err()
	})
	if err != nil {
		return RankingResult{}, err
	}
	var result RankingResult
	err = decodeMethodResponse(data, result.UnmarshalNEX)
	return result, err
}

func (client *RankingClient) GetRankingByUniqueIDList(ctx context.Context, ids []uint64, mode uint8, category uint32, order RankingOrderParam, uniqueID uint64) (RankingResult, error) {
	data, err := client.parameters(ctx, RankingMethodGetRankingByUniqueIDList, func(writer *Writer) error {
		if err := WriteList(writer, ids, func(writer *Writer, id uint64) error {
			writer.Uint64(id)
			return writer.Err()
		}); err != nil {
			return err
		}
		writer.Uint8(mode)
		writer.Uint32(category)
		if err := order.MarshalNEX(writer); err != nil {
			return err
		}
		writer.Uint64(uniqueID)
		return writer.Err()
	})
	if err != nil {
		return RankingResult{}, err
	}
	var result RankingResult
	err = decodeMethodResponse(data, result.UnmarshalNEX)
	return result, err
}

func (client *RankingClient) GetCachedTopXRanking(ctx context.Context, category uint32, order RankingOrderParam) (RankingCachedResult, error) {
	data, err := client.parameters(ctx, RankingMethodGetCachedTopXRanking, func(writer *Writer) error {
		writer.Uint32(category)
		return order.MarshalNEX(writer)
	})
	if err != nil {
		return RankingCachedResult{}, err
	}
	var result RankingCachedResult
	err = decodeMethodResponse(data, result.UnmarshalNEX)
	return result, err
}

func (client *RankingClient) GetCachedTopXRankings(ctx context.Context, categories []uint32, orders []RankingOrderParam) ([]RankingCachedResult, error) {
	data, err := client.parameters(ctx, RankingMethodGetCachedTopXRankings, func(writer *Writer) error {
		if len(categories) != len(orders) {
			return errors.New("nex: category and ranking order counts differ")
		}
		if err := writeUint32List(writer, categories); err != nil {
			return err
		}
		return WriteList(writer, orders, func(writer *Writer, order RankingOrderParam) error {
			return order.MarshalNEX(writer)
		})
	})
	if err != nil {
		return nil, err
	}
	return ReadList(NewReader(data), func(reader *Reader) (RankingCachedResult, error) {
		var result RankingCachedResult
		return result, result.UnmarshalNEX(reader)
	})
}

func (client *RankingClient) noResult(ctx context.Context, methodID uint32, encode func(*Writer) error) error {
	_, err := client.parameters(ctx, methodID, encode)
	return err
}

func (client *RankingClient) parameters(ctx context.Context, methodID uint32, encode func(*Writer) error) ([]byte, error) {
	parameters, err := encodeMethodParameters(encode)
	if err != nil {
		return nil, err
	}
	return client.Call(ctx, methodID, parameters)
}

func writeUint8List(writer *Writer, values []uint8) error {
	return WriteList(writer, values, func(writer *Writer, value uint8) error {
		writer.Uint8(value)
		return writer.Err()
	})
}

func readUint8List(reader *Reader) ([]uint8, error) {
	return ReadList(reader, func(reader *Reader) (uint8, error) {
		value := reader.Uint8()
		return value, reader.Err()
	})
}

func writeUint32List(writer *Writer, values []uint32) error {
	return WriteList(writer, values, func(writer *Writer, value uint32) error {
		writer.Uint32(value)
		return writer.Err()
	})
}
