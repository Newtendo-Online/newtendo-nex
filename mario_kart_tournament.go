package nex

import (
	"context"
	"errors"
	"fmt"
)

// MarioKart8 tournament methods observed on the MatchmakeExtension protocol.
const (
	MarioKart8MethodTournamentSearch uint32 = 0x39
	MarioKart8MethodFindTournaments  uint32 = 0x3a
	MarioKart8MethodCreateTournament uint32 = 0x3d
	MarioKart8MethodDeleteTournament uint32 = 0x3e
	MarioKart8MethodJoinTournament   uint32 = 0x3f
)

// MarioKart8Tournament preserves a title-defined tournament blob while
// exposing the version framing used by the NEX method.
type MarioKart8Tournament struct {
	Version uint8
	Data    []byte
}

// MarioKart8TournamentClient provides typed access to MK8 tournament methods.
// Data remains opaque because its internal layout is title- and revision-specific.
type MarioKart8TournamentClient struct{ ProtocolClient }

// NewMarioKart8TournamentClient creates an MK8 tournament client.
func NewMarioKart8TournamentClient(invoker RMCInvoker) *MarioKart8TournamentClient {
	return &MarioKart8TournamentClient{
		ProtocolClient: NewProtocolClient(invoker, ProtocolMatchmakingExtension),
	}
}

// Search requests the currently available tournaments.
func (client *MarioKart8TournamentClient) Search(ctx context.Context) ([]MarioKart8Tournament, error) {
	var tournaments []MarioKart8Tournament
	err := client.CallTyped(ctx, MarioKart8MethodTournamentSearch, nil, func(reader *Reader) error {
		var err error
		tournaments, err = decodeMarioKart8TournamentList(reader)
		return err
	})
	return tournaments, err
}

// FindByIDs requests the given tournament IDs in the same order as supplied.
func (client *MarioKart8TournamentClient) FindByIDs(ctx context.Context, ids []uint32) ([]MarioKart8Tournament, error) {
	var tournaments []MarioKart8Tournament
	err := client.CallTyped(ctx, MarioKart8MethodFindTournaments, func(writer *Writer) error {
		writer.Uint32(uint32(len(ids)))
		for _, id := range ids {
			writer.Uint32(id)
		}
		return writer.Err()
	}, func(reader *Reader) error {
		var err error
		tournaments, err = decodeMarioKart8TournamentList(reader)
		return err
	})
	return tournaments, err
}

// Create submits a versioned tournament blob and returns the server's
// completed blob, which may contain a server-assigned ID, mark, or share code.
func (client *MarioKart8TournamentClient) Create(ctx context.Context, tournament MarioKart8Tournament) (MarioKart8Tournament, error) {
	if len(tournament.Data) == 0 {
		return MarioKart8Tournament{}, errors.New("nex: MK8 tournament data is empty")
	}
	var created MarioKart8Tournament
	err := client.CallTyped(ctx, MarioKart8MethodCreateTournament, func(writer *Writer) error {
		writer.Uint8(tournament.Version)
		writer.Uint32(uint32(len(tournament.Data)))
		writer.data = append(writer.data, tournament.Data...)
		return writer.Err()
	}, func(reader *Reader) error {
		var err error
		created, err = decodeMarioKart8Tournament(reader)
		return err
	})
	return created, err
}

// Delete removes a tournament by ID.
func (client *MarioKart8TournamentClient) Delete(ctx context.Context, id uint32) error {
	return client.CallTyped(ctx, MarioKart8MethodDeleteTournament, func(writer *Writer) error {
		writer.Uint32(id)
		return writer.Err()
	}, nil)
}

// Join registers the current principal for a tournament by ID.
func (client *MarioKart8TournamentClient) Join(ctx context.Context, id uint32) error {
	return client.CallTyped(ctx, MarioKart8MethodJoinTournament, func(writer *Writer) error {
		writer.Uint32(id)
		return writer.Err()
	}, nil)
}

func decodeMarioKart8TournamentList(reader *Reader) ([]MarioKart8Tournament, error) {
	count := reader.Uint32()
	if err := reader.Err(); err != nil {
		return nil, err
	}
	// Each item needs at least a one-byte version and four-byte size. Check
	// before allocating so a corrupt count cannot trigger an excessive allocation.
	if uint64(count) > uint64(reader.Remaining()/5) {
		return nil, fmt.Errorf("nex: MK8 tournament count %d exceeds response size", count)
	}
	tournaments := make([]MarioKart8Tournament, 0, count)
	for index := uint32(0); index < count; index++ {
		tournament, err := decodeMarioKart8Tournament(reader)
		if err != nil {
			return nil, fmt.Errorf("nex: decode MK8 tournament %d: %w", index, err)
		}
		tournaments = append(tournaments, tournament)
	}
	return tournaments, reader.Err()
}

func decodeMarioKart8Tournament(reader *Reader) (MarioKart8Tournament, error) {
	version := reader.Uint8()
	size := reader.Uint32()
	if err := reader.Err(); err != nil {
		return MarioKart8Tournament{}, err
	}
	if uint64(size) > uint64(reader.Remaining()) {
		return MarioKart8Tournament{}, fmt.Errorf("nex: MK8 tournament blob size %d exceeds remaining response bytes", size)
	}
	data := append([]byte(nil), reader.take(int(size))...)
	return MarioKart8Tournament{Version: version, Data: data}, reader.Err()
}
