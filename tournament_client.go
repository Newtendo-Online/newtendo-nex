package nex

import (
	"context"
	"errors"
	"fmt"
)

// Tournament methods observed on the MatchmakeExtension protocol. The wire
// framing is validated against an MK8 capture; games may reuse IDs with other
// payload schemas.
const (
	TournamentMethodSearch uint32 = 0x39
	TournamentMethodFind   uint32 = 0x3a
	TournamentMethodCreate uint32 = 0x3d
	TournamentMethodDelete uint32 = 0x3e
	TournamentMethodJoin   uint32 = 0x3f
)

// Original title-specific constant names are retained for source compatibility.
const (
	MarioKart8MethodTournamentSearch = TournamentMethodSearch
	MarioKart8MethodFindTournaments  = TournamentMethodFind
	MarioKart8MethodCreateTournament = TournamentMethodCreate
	MarioKart8MethodDeleteTournament = TournamentMethodDelete
	MarioKart8MethodJoinTournament   = TournamentMethodJoin
)

// Tournament preserves a title-defined tournament blob while exposing the
// version framing used by the observed NEX methods.
type Tournament struct {
	Version uint8
	Data    []byte
}

// TournamentClient provides typed access to the observed tournament methods.
// Data remains opaque because its internal layout varies by game and revision.
type TournamentClient struct{ ProtocolClient }

// NewTournamentClient creates a client for the MatchmakeExtension tournament methods.
func NewTournamentClient(invoker RMCInvoker) *TournamentClient {
	return &TournamentClient{
		ProtocolClient: NewProtocolClient(invoker, ProtocolMatchmakingExtension),
	}
}

// Search requests the currently available tournaments.
func (client *TournamentClient) Search(ctx context.Context) ([]Tournament, error) {
	var tournaments []Tournament
	err := client.CallTyped(ctx, TournamentMethodSearch, nil, func(reader *Reader) error {
		var err error
		tournaments, err = decodeTournamentList(reader)
		return err
	})
	return tournaments, err
}

// FindByIDs requests the given tournament IDs in the same order as supplied.
func (client *TournamentClient) FindByIDs(ctx context.Context, ids []uint32) ([]Tournament, error) {
	var tournaments []Tournament
	err := client.CallTyped(ctx, TournamentMethodFind, func(writer *Writer) error {
		writer.Uint32(uint32(len(ids)))
		for _, id := range ids {
			writer.Uint32(id)
		}
		return writer.Err()
	}, func(reader *Reader) error {
		var err error
		tournaments, err = decodeTournamentList(reader)
		return err
	})
	return tournaments, err
}

// Create submits a versioned tournament blob and returns the server's
// completed blob, which may contain a server-assigned ID, mark, or share code.
func (client *TournamentClient) Create(ctx context.Context, tournament Tournament) (Tournament, error) {
	if len(tournament.Data) == 0 {
		return Tournament{}, errors.New("nex: tournament data is empty")
	}
	var created Tournament
	err := client.CallTyped(ctx, TournamentMethodCreate, func(writer *Writer) error {
		writer.Uint8(tournament.Version)
		writer.Uint32(uint32(len(tournament.Data)))
		writer.data = append(writer.data, tournament.Data...)
		return writer.Err()
	}, func(reader *Reader) error {
		var err error
		created, err = decodeTournament(reader)
		return err
	})
	return created, err
}

// Delete removes a tournament by ID.
func (client *TournamentClient) Delete(ctx context.Context, id uint32) error {
	return client.CallTyped(ctx, TournamentMethodDelete, func(writer *Writer) error {
		writer.Uint32(id)
		return writer.Err()
	}, nil)
}

// Join registers the current principal for a tournament by ID.
func (client *TournamentClient) Join(ctx context.Context, id uint32) error {
	return client.CallTyped(ctx, TournamentMethodJoin, func(writer *Writer) error {
		writer.Uint32(id)
		return writer.Err()
	}, nil)
}

func decodeTournamentList(reader *Reader) ([]Tournament, error) {
	count := reader.Uint32()
	if err := reader.Err(); err != nil {
		return nil, err
	}
	// Each item needs at least a one-byte version and four-byte size. Check
	// before allocating so a corrupt count cannot trigger an excessive allocation.
	if uint64(count) > uint64(reader.Remaining()/5) {
		return nil, fmt.Errorf("nex: tournament count %d exceeds response size", count)
	}
	tournaments := make([]Tournament, 0, count)
	for index := uint32(0); index < count; index++ {
		tournament, err := decodeTournament(reader)
		if err != nil {
			return nil, fmt.Errorf("nex: decode tournament %d: %w", index, err)
		}
		tournaments = append(tournaments, tournament)
	}
	return tournaments, reader.Err()
}

func decodeTournament(reader *Reader) (Tournament, error) {
	version := reader.Uint8()
	size := reader.Uint32()
	if err := reader.Err(); err != nil {
		return Tournament{}, err
	}
	if uint64(size) > uint64(reader.Remaining()) {
		return Tournament{}, fmt.Errorf("nex: tournament blob size %d exceeds remaining response bytes", size)
	}
	data := append([]byte(nil), reader.take(int(size))...)
	return Tournament{Version: version, Data: data}, reader.Err()
}

// MarioKart8Tournament and MarioKart8TournamentClient are retained as aliases
// for callers of the initial title-specific API names.
type MarioKart8Tournament = Tournament
type MarioKart8TournamentClient = TournamentClient

// NewMarioKart8TournamentClient is kept for compatibility; prefer NewTournamentClient.
func NewMarioKart8TournamentClient(invoker RMCInvoker) *TournamentClient {
	return NewTournamentClient(invoker)
}
