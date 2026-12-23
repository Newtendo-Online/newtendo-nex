package nex

import (
	"context"
	"errors"
	"fmt"
)

const (
	RankingUploadScore              uint32 = 0x01
	RankingDeleteScore              uint32 = 0x02
	RankingDeleteAllScores          uint32 = 0x03
	RankingUploadCommonData         uint32 = 0x04
	RankingDeleteCommonData         uint32 = 0x05
	RankingGetCommonData            uint32 = 0x06
	RankingChangeAttributes         uint32 = 0x07
	RankingChangeAllAttributes      uint32 = 0x08
	RankingGetRanking               uint32 = 0x09
	RankingGetApproxOrder           uint32 = 0x0A
	RankingGetStats                 uint32 = 0x0B
	RankingGetRankingByPIDList      uint32 = 0x0C
	RankingGetRankingByUniqueIDList uint32 = 0x0D
	RankingGetCachedTopXRanking     uint32 = 0x0E
	RankingGetCachedTopXRankings    uint32 = 0x0F
)

// RankingMode specifies which part of a ranking a query requests.
type RankingMode uint8

const (
	RankingModeGlobal     RankingMode = 0
	RankingModeAroundSelf RankingMode = 1
	RankingModePersonal   RankingMode = 4
)

// RankingStatFlags selects the statistics returned by GetStats.
type RankingStatFlags uint32

const (
	RankingStatEntryCount RankingStatFlags = 0x01
	RankingStatScoreSum   RankingStatFlags = 0x02
	RankingStatLowest     RankingStatFlags = 0x04
	RankingStatHighest    RankingStatFlags = 0x08
	RankingStatAverage    RankingStatFlags = 0x10
)

const maxRankingListEntries = 1 << 20

// RankingOrderParam controls rank ordering, filtering, and pagination.
type RankingOrderParam struct {
	OrderCalculation uint8
	GroupIndex       uint8
	GroupNum         uint8
	TimeScope        uint8
	Offset           uint32
	Length           uint8
}

// MarshalNEX encodes the ranking order parameters as a NEX structure.
func (value RankingOrderParam) MarshalNEX(stream *StreamOut) error {
	return marshalRankingStructure(stream, func(fields *StreamOut) error {
		fields.Uint8(value.OrderCalculation)
		fields.Uint8(value.GroupIndex)
		fields.Uint8(value.GroupNum)
		fields.Uint8(value.TimeScope)
		fields.Uint32(value.Offset)
		fields.Uint8(value.Length)
		return fields.Err()
	})
}

// UnmarshalNEX decodes ranking order parameters from a NEX structure.
func (value *RankingOrderParam) UnmarshalNEX(stream *StreamIn) error {
	return unmarshalRankingStructure(stream, func(fields *StreamIn) error {
		value.OrderCalculation = fields.Uint8()
		value.GroupIndex = fields.Uint8()
		value.GroupNum = fields.Uint8()
		value.TimeScope = fields.Uint8()
		value.Offset = fields.Uint32()
		value.Length = fields.Uint8()
		return fields.Err()
	})
}

// RankingScoreData contains one score submission and its optional group data.
type RankingScoreData struct {
	Category   uint32
	Score      uint32
	OrderBy    uint8
	UpdateMode uint8
	Groups     []uint8
	Param      uint64
}

// MarshalNEX encodes score data as a NEX structure.
func (value RankingScoreData) MarshalNEX(stream *StreamOut) error {
	return marshalRankingStructure(stream, func(fields *StreamOut) error {
		fields.Uint32(value.Category)
		fields.Uint32(value.Score)
		fields.Uint8(value.OrderBy)
		fields.Uint8(value.UpdateMode)
		if err := writeRankingByteList(fields, value.Groups); err != nil {
			return err
		}
		fields.Uint64(value.Param)
		return fields.Err()
	})
}

// UnmarshalNEX decodes score data from a NEX structure.
func (value *RankingScoreData) UnmarshalNEX(stream *StreamIn) error {
	return unmarshalRankingStructure(stream, func(fields *StreamIn) error {
		value.Category = fields.Uint32()
		value.Score = fields.Uint32()
		value.OrderBy = fields.Uint8()
		value.UpdateMode = fields.Uint8()
		groups, err := readRankingByteList(fields)
		if err != nil {
			return err
		}
		value.Groups = groups
		value.Param = fields.Uint64()
		return fields.Err()
	})
}

// RankingChangeAttributesParam describes changes to score group attributes.
type RankingChangeAttributesParam struct {
	ModificationFlag uint8
	Groups           []uint8
	Param            uint64
}

// MarshalNEX encodes the attribute changes as a NEX structure.
func (value RankingChangeAttributesParam) MarshalNEX(stream *StreamOut) error {
	return marshalRankingStructure(stream, func(fields *StreamOut) error {
		fields.Uint8(value.ModificationFlag)
		if err := writeRankingByteList(fields, value.Groups); err != nil {
			return err
		}
		fields.Uint64(value.Param)
		return fields.Err()
	})
}

// UnmarshalNEX decodes attribute changes from a NEX structure.
func (value *RankingChangeAttributesParam) UnmarshalNEX(stream *StreamIn) error {
	return unmarshalRankingStructure(stream, func(fields *StreamIn) error {
		value.ModificationFlag = fields.Uint8()
		groups, err := readRankingByteList(fields)
		if err != nil {
			return err
		}
		value.Groups = groups
		value.Param = fields.Uint64()
		return fields.Err()
	})
}

// RankingRankData represents one entry in a ranking result.
type RankingRankData struct {
	PrincipalID PID
	UniqueID    uint64
	Order       uint32
	Category    uint32
	Score       uint32
	Groups      []uint8
	Param       uint64
	CommonData  []byte
}

// MarshalNEX encodes a ranking entry as a NEX structure.
func (value RankingRankData) MarshalNEX(stream *StreamOut) error {
	return marshalRankingStructure(stream, func(fields *StreamOut) error {
		fields.PID(value.PrincipalID)
		fields.Uint64(value.UniqueID)
		fields.Uint32(value.Order)
		fields.Uint32(value.Category)
		fields.Uint32(value.Score)
		if err := writeRankingByteList(fields, value.Groups); err != nil {
			return err
		}
		fields.Uint64(value.Param)
		fields.Buffer(value.CommonData)
		return fields.Err()
	})
}

// UnmarshalNEX decodes a ranking entry from a NEX structure.
func (value *RankingRankData) UnmarshalNEX(stream *StreamIn) error {
	return unmarshalRankingStructure(stream, func(fields *StreamIn) error {
		value.PrincipalID = fields.PID()
		value.UniqueID = fields.Uint64()
		value.Order = fields.Uint32()
		value.Category = fields.Uint32()
		value.Score = fields.Uint32()
		groups, err := readRankingByteList(fields)
		if err != nil {
			return err
		}
		value.Groups = groups
		value.Param = fields.Uint64()
		value.CommonData = fields.Buffer()
		return fields.Err()
	})
}

// RankingResult contains ranking entries, total server count, and start time.
type RankingResult struct {
	RankDataList []RankingRankData
	TotalCount   uint32
	SinceTime    DateTime
}

// MarshalNEX encodes a ranking result as a NEX structure.
func (value RankingResult) MarshalNEX(stream *StreamOut) error {
	return marshalRankingStructure(stream, func(fields *StreamOut) error {
		if err := writeRankingRankDataList(fields, value.RankDataList); err != nil {
			return err
		}
		fields.Uint32(value.TotalCount)
		fields.Uint64(uint64(value.SinceTime))
		return fields.Err()
	})
}

// UnmarshalNEX decodes a ranking result from a NEX structure.
func (value *RankingResult) UnmarshalNEX(stream *StreamIn) error {
	return unmarshalRankingStructure(stream, func(fields *StreamIn) error {
		entries, err := readRankingRankDataList(fields)
		if err != nil {
			return err
		}
		value.RankDataList = entries
		value.TotalCount = fields.Uint32()
		value.SinceTime = DateTime(fields.Uint64())
		return fields.Err()
	})
}

// RankingCachedResult adds cache timing metadata to a ranking result.
type RankingCachedResult struct {
	RankingResult
	CreatedTime DateTime
	ExpiredTime DateTime
	MaxLength   uint8
}

// MarshalNEX encodes a cached ranking result and its cache metadata.
func (value RankingCachedResult) MarshalNEX(stream *StreamOut) error {
	if err := value.RankingResult.MarshalNEX(stream); err != nil {
		return err
	}
	return marshalRankingStructure(stream, func(fields *StreamOut) error {
		fields.Uint64(uint64(value.CreatedTime))
		fields.Uint64(uint64(value.ExpiredTime))
		fields.Uint8(value.MaxLength)
		return fields.Err()
	})
}

// UnmarshalNEX decodes a cached ranking result and its cache metadata.
func (value *RankingCachedResult) UnmarshalNEX(stream *StreamIn) error {
	if err := value.RankingResult.UnmarshalNEX(stream); err != nil {
		return err
	}
	return unmarshalRankingStructure(stream, func(fields *StreamIn) error {
		value.CreatedTime = DateTime(fields.Uint64())
		value.ExpiredTime = DateTime(fields.Uint64())
		value.MaxLength = fields.Uint8()
		return fields.Err()
	})
}

// RankingStats contains the five numeric aggregates returned by GetStats.
type RankingStats struct {
	StatsList []float64
}

// MarshalNEX encodes ranking statistics as a NEX structure.
func (value RankingStats) MarshalNEX(stream *StreamOut) error {
	return marshalRankingStructure(stream, func(fields *StreamOut) error {
		fields.Uint32(uint32(len(value.StatsList)))
		for _, stat := range value.StatsList {
			fields.Float64(stat)
		}
		return fields.Err()
	})
}

// UnmarshalNEX decodes ranking statistics from a NEX structure.
func (value *RankingStats) UnmarshalNEX(stream *StreamIn) error {
	return unmarshalRankingStructure(stream, func(fields *StreamIn) error {
		count, err := readRankingListCount(fields)
		if err != nil {
			return err
		}
		value.StatsList = make([]float64, count)
		for index := range value.StatsList {
			value.StatsList[index] = fields.Float64()
		}
		return fields.Err()
	})
}

// RankingProtocol registers game-specific Ranking method handlers.
// Categories, storage policy, and title extensions remain application-owned.
type RankingProtocol struct {
	Handlers map[uint32]MethodHandler
}

// ID returns the NEX protocol number for Ranking.
func (*RankingProtocol) ID() uint16 { return ProtocolRanking }

// Register installs the supplied Ranking handlers on an endpoint.
func (p *RankingProtocol) Register(endpoint *Endpoint) {
	registerMethodMap(endpoint, ProtocolRanking, p.Handlers)
}

// RankingClient provides typed calls to the common Ranking methods.
type RankingClient struct{ ProtocolClient }

// NewRankingClient creates a client for the Ranking protocol.
func NewRankingClient(invoker RMCInvoker) *RankingClient {
	return &RankingClient{ProtocolClient: NewProtocolClient(invoker, ProtocolRanking)}
}

// Call invokes a Ranking method with already encoded NEX parameters.
func (c *RankingClient) Call(ctx context.Context, methodID uint32, parameters []byte) ([]byte, error) {
	return c.ProtocolClient.Call(ctx, methodID, parameters)
}

// UploadScore submits a score and the associated NEX unique ID.
func (c *RankingClient) UploadScore(ctx context.Context, score RankingScoreData, uniqueID uint64) error {
	return c.CallTyped(ctx, RankingUploadScore, func(stream *StreamOut) error {
		if err := score.MarshalNEX(stream); err != nil {
			return err
		}
		stream.Uint64(uniqueID)
		return stream.Err()
	}, nil)
}

// DeleteScore deletes one category score for the supplied NEX unique ID.
func (c *RankingClient) DeleteScore(ctx context.Context, category uint32, uniqueID uint64) error {
	return c.CallTyped(ctx, RankingDeleteScore, func(stream *StreamOut) error {
		stream.Uint32(category)
		stream.Uint64(uniqueID)
		return stream.Err()
	}, nil)
}

// DeleteAllScores deletes all ranking scores for the supplied NEX unique ID.
func (c *RankingClient) DeleteAllScores(ctx context.Context, uniqueID uint64) error {
	return c.CallTyped(ctx, RankingDeleteAllScores, func(stream *StreamOut) error {
		stream.Uint64(uniqueID)
		return stream.Err()
	}, nil)
}

// UploadCommonData stores game-specific common data for a ranking entry.
func (c *RankingClient) UploadCommonData(ctx context.Context, commonData []byte, uniqueID uint64) error {
	return c.CallTyped(ctx, RankingUploadCommonData, func(stream *StreamOut) error {
		stream.Buffer(commonData)
		stream.Uint64(uniqueID)
		return stream.Err()
	}, nil)
}

// DeleteCommonData deletes common data for the supplied NEX unique ID.
func (c *RankingClient) DeleteCommonData(ctx context.Context, uniqueID uint64) error {
	return c.CallTyped(ctx, RankingDeleteCommonData, func(stream *StreamOut) error {
		stream.Uint64(uniqueID)
		return stream.Err()
	}, nil)
}

// GetCommonData retrieves game-specific common data for the supplied unique ID.
func (c *RankingClient) GetCommonData(ctx context.Context, uniqueID uint64) ([]byte, error) {
	var commonData []byte
	err := c.CallTyped(ctx, RankingGetCommonData, func(stream *StreamOut) error {
		stream.Uint64(uniqueID)
		return stream.Err()
	}, func(stream *StreamIn) error {
		commonData = stream.Buffer()
		return stream.Err()
	})
	return commonData, err
}

// ChangeAttributes updates one category's score attributes for a unique ID.
func (c *RankingClient) ChangeAttributes(ctx context.Context, category uint32, change RankingChangeAttributesParam, uniqueID uint64) error {
	return c.CallTyped(ctx, RankingChangeAttributes, func(stream *StreamOut) error {
		stream.Uint32(category)
		if err := change.MarshalNEX(stream); err != nil {
			return err
		}
		stream.Uint64(uniqueID)
		return stream.Err()
	}, nil)
}

// ChangeAllAttributes updates score attributes in all categories for a unique ID.
func (c *RankingClient) ChangeAllAttributes(ctx context.Context, change RankingChangeAttributesParam, uniqueID uint64) error {
	return c.CallTyped(ctx, RankingChangeAllAttributes, func(stream *StreamOut) error {
		if err := change.MarshalNEX(stream); err != nil {
			return err
		}
		stream.Uint64(uniqueID)
		return stream.Err()
	}, nil)
}

// GetRanking requests a ranking page using the supplied mode and filters.
func (c *RankingClient) GetRanking(ctx context.Context, mode RankingMode, category uint32, order RankingOrderParam, uniqueID uint64, principalID PID) (RankingResult, error) {
	var result RankingResult
	err := c.CallTyped(ctx, RankingGetRanking, func(stream *StreamOut) error {
		stream.Uint8(uint8(mode))
		stream.Uint32(category)
		if err := order.MarshalNEX(stream); err != nil {
			return err
		}
		stream.Uint64(uniqueID)
		stream.PID(principalID)
		return stream.Err()
	}, result.UnmarshalNEX)
	return result, err
}

// GetApproxOrder returns the approximate rank of a score in a category.
func (c *RankingClient) GetApproxOrder(ctx context.Context, category uint32, order RankingOrderParam, score uint32, uniqueID uint64, principalID PID) (uint32, error) {
	var rank uint32
	err := c.CallTyped(ctx, RankingGetApproxOrder, func(stream *StreamOut) error {
		stream.Uint32(category)
		if err := order.MarshalNEX(stream); err != nil {
			return err
		}
		stream.Uint32(score)
		stream.Uint64(uniqueID)
		stream.PID(principalID)
		return stream.Err()
	}, func(stream *StreamIn) error {
		rank = stream.Uint32()
		return stream.Err()
	})
	return rank, err
}

// GetStats retrieves the requested aggregates for one ranking category.
func (c *RankingClient) GetStats(ctx context.Context, category uint32, order RankingOrderParam, flags RankingStatFlags) (RankingStats, error) {
	var stats RankingStats
	err := c.CallTyped(ctx, RankingGetStats, func(stream *StreamOut) error {
		stream.Uint32(category)
		if err := order.MarshalNEX(stream); err != nil {
			return err
		}
		stream.Uint32(uint32(flags))
		return stream.Err()
	}, stats.UnmarshalNEX)
	return stats, err
}

// GetRankingByPIDList retrieves ranking entries for specific principal IDs.
func (c *RankingClient) GetRankingByPIDList(ctx context.Context, principalIDs []PID, mode RankingMode, category uint32, order RankingOrderParam, uniqueID uint64) (RankingResult, error) {
	var result RankingResult
	err := c.CallTyped(ctx, RankingGetRankingByPIDList, func(stream *StreamOut) error {
		if err := writeRankingPIDList(stream, principalIDs); err != nil {
			return err
		}
		stream.Uint8(uint8(mode))
		stream.Uint32(category)
		if err := order.MarshalNEX(stream); err != nil {
			return err
		}
		stream.Uint64(uniqueID)
		return stream.Err()
	}, result.UnmarshalNEX)
	return result, err
}

// GetRankingByUniqueIDList retrieves ranking entries for specific unique IDs.
func (c *RankingClient) GetRankingByUniqueIDList(ctx context.Context, uniqueIDs []uint64, mode RankingMode, category uint32, order RankingOrderParam, uniqueID uint64) (RankingResult, error) {
	var result RankingResult
	err := c.CallTyped(ctx, RankingGetRankingByUniqueIDList, func(stream *StreamOut) error {
		if err := writeRankingUint64List(stream, uniqueIDs); err != nil {
			return err
		}
		stream.Uint8(uint8(mode))
		stream.Uint32(category)
		if err := order.MarshalNEX(stream); err != nil {
			return err
		}
		stream.Uint64(uniqueID)
		return stream.Err()
	}, result.UnmarshalNEX)
	return result, err
}

// GetCachedTopXRanking retrieves a cached ranking page for one category.
func (c *RankingClient) GetCachedTopXRanking(ctx context.Context, category uint32, order RankingOrderParam) (RankingCachedResult, error) {
	var result RankingCachedResult
	err := c.CallTyped(ctx, RankingGetCachedTopXRanking, func(stream *StreamOut) error {
		stream.Uint32(category)
		return order.MarshalNEX(stream)
	}, result.UnmarshalNEX)
	return result, err
}

// GetCachedTopXRankings retrieves cached ranking pages for multiple categories.
func (c *RankingClient) GetCachedTopXRankings(ctx context.Context, categories []uint32, orders []RankingOrderParam) ([]RankingCachedResult, error) {
	if len(categories) != len(orders) {
		return nil, errors.New("nex: ranking categories and order parameters must have equal lengths")
	}
	var results []RankingCachedResult
	err := c.CallTyped(ctx, RankingGetCachedTopXRankings, func(stream *StreamOut) error {
		if err := writeRankingUint32List(stream, categories); err != nil {
			return err
		}
		stream.Uint32(uint32(len(orders)))
		for _, order := range orders {
			if err := order.MarshalNEX(stream); err != nil {
				return err
			}
		}
		return stream.Err()
	}, func(stream *StreamIn) error {
		count, err := readRankingListCount(stream)
		if err != nil {
			return err
		}
		results = make([]RankingCachedResult, count)
		for index := range results {
			if err := results[index].UnmarshalNEX(stream); err != nil {
				return err
			}
		}
		return stream.Err()
	})
	return results, err
}

// marshalRankingStructure writes fields with the version and length header
// selected by the active NEX settings.
func marshalRankingStructure(stream *StreamOut, encode func(*StreamOut) error) error {
	fields, err := NewStreamOutWithSettings(stream.settings)
	if err != nil {
		return err
	}
	if err := encode(fields); err != nil {
		return err
	}
	body, err := fields.Bytes()
	if err != nil {
		return err
	}
	if stream.settings.StructHeader {
		stream.Uint8(0)
		stream.Uint32(uint32(len(body)))
	}
	stream.data = append(stream.data, body...)
	return stream.Err()
}

// unmarshalRankingStructure reads a versioned structure when enabled by settings.
func unmarshalRankingStructure(stream *StreamIn, decode func(*StreamIn) error) error {
	fields := stream
	if stream.settings.StructHeader {
		stream.Uint8()
		contentLength := stream.Uint32()
		if err := stream.Err(); err != nil {
			return err
		}
		content := stream.take(int(contentLength))
		if err := stream.Err(); err != nil {
			return err
		}
		fields = &StreamIn{data: content, settings: stream.settings}
	}
	if err := decode(fields); err != nil {
		return err
	}
	if err := fields.Err(); err != nil {
		return err
	}
	if fields.Remaining() != 0 {
		return fmt.Errorf("nex: ranking structure has %d trailing bytes", fields.Remaining())
	}
	return nil
}

// writeRankingByteList encodes a NEX list of bytes.
func writeRankingByteList(stream *StreamOut, values []uint8) error {
	if len(values) > maxRankingListEntries {
		return fmt.Errorf("nex: ranking byte list is too large: %d entries", len(values))
	}
	stream.Uint32(uint32(len(values)))
	for _, value := range values {
		stream.Uint8(value)
	}
	return stream.Err()
}

// readRankingByteList decodes a NEX list of bytes.
func readRankingByteList(stream *StreamIn) ([]uint8, error) {
	count, err := readRankingListCount(stream)
	if err != nil {
		return nil, err
	}
	values := make([]uint8, count)
	for index := range values {
		values[index] = stream.Uint8()
	}
	return values, stream.Err()
}

// writeRankingPIDList encodes a NEX list of principal IDs.
func writeRankingPIDList(stream *StreamOut, values []PID) error {
	if len(values) > maxRankingListEntries {
		return fmt.Errorf("nex: ranking PID list is too large: %d entries", len(values))
	}
	stream.Uint32(uint32(len(values)))
	for _, value := range values {
		stream.PID(value)
	}
	return stream.Err()
}

// writeRankingUint32List encodes a NEX list of 32-bit unsigned integers.
func writeRankingUint32List(stream *StreamOut, values []uint32) error {
	if len(values) > maxRankingListEntries {
		return fmt.Errorf("nex: ranking uint32 list is too large: %d entries", len(values))
	}
	stream.Uint32(uint32(len(values)))
	for _, value := range values {
		stream.Uint32(value)
	}
	return stream.Err()
}

// writeRankingUint64List encodes a NEX list of 64-bit unsigned integers.
func writeRankingUint64List(stream *StreamOut, values []uint64) error {
	if len(values) > maxRankingListEntries {
		return fmt.Errorf("nex: ranking uint64 list is too large: %d entries", len(values))
	}
	stream.Uint32(uint32(len(values)))
	for _, value := range values {
		stream.Uint64(value)
	}
	return stream.Err()
}

// readRankingListCount reads and bounds-checks a NEX list count.
func readRankingListCount(stream *StreamIn) (int, error) {
	count := stream.Uint32()
	if err := stream.Err(); err != nil {
		return 0, err
	}
	if count > maxRankingListEntries {
		return 0, fmt.Errorf("nex: ranking list is too large: %d entries", count)
	}
	return int(count), nil
}

// writeRankingRankDataList encodes a NEX list of ranking entries.
func writeRankingRankDataList(stream *StreamOut, values []RankingRankData) error {
	if len(values) > maxRankingListEntries {
		return fmt.Errorf("nex: ranking result is too large: %d entries", len(values))
	}
	stream.Uint32(uint32(len(values)))
	for _, value := range values {
		if err := value.MarshalNEX(stream); err != nil {
			return err
		}
	}
	return stream.Err()
}

// readRankingRankDataList decodes a NEX list of ranking entries.
func readRankingRankDataList(stream *StreamIn) ([]RankingRankData, error) {
	count, err := readRankingListCount(stream)
	if err != nil {
		return nil, err
	}
	values := make([]RankingRankData, count)
	for index := range values {
		if err := values[index].UnmarshalNEX(stream); err != nil {
			return nil, err
		}
	}
	return values, nil
}
