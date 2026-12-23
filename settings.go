package nex

import "fmt"

// KeyDerivation selects the NEX Kerberos source-key derivation algorithm.
type KeyDerivation uint8

const (
	KeyDerivationOld KeyDerivation = iota
	KeyDerivationNew
)

// Settings holds the NEX and PRUDPLite values shared by codecs and clients.
type Settings struct {
	PIDSize       uint8
	AccessKey     string
	NEXVersion    uint32
	StructHeader  bool
	FragmentSize  int
	KeySize       uint8
	KeyDerivation KeyDerivation
	TicketVersion uint8
}

// DefaultSettings returns the Switch PRUDPLite NEX profile.
// DefaultSettings returns the standard Switch NEX and PRUDPLite profile.
func DefaultSettings() Settings {
	return Settings{
		PIDSize:       8,
		NEXVersion:    40000,
		StructHeader:  true,
		FragmentSize:  1300,
		KeySize:       32,
		KeyDerivation: KeyDerivationNew,
		TicketVersion: 1,
	}
}

// NewSettings returns the default Switch profile configured for a title.
// NewSettings returns the Switch profile with a title's access key and NEX version.
func NewSettings(accessKey string, nexVersion uint32) Settings {
	settings := DefaultSettings()
	settings.AccessKey = accessKey
	settings.NEXVersion = nexVersion
	return settings
}

// Validate checks that the settings describe a supported NEX profile.
// Validate checks that all configured wire-format values are supported.
func (settings Settings) Validate() error {
	if settings.PIDSize != 4 && settings.PIDSize != 8 {
		return fmt.Errorf("nex: PID size must be 4 or 8 bytes, got %d", settings.PIDSize)
	}
	if settings.FragmentSize <= 0 || settings.FragmentSize > 65535 {
		return fmt.Errorf("nex: fragment size must be between 1 and 65535, got %d", settings.FragmentSize)
	}
	if settings.KeySize != 16 && settings.KeySize != 32 {
		return fmt.Errorf("nex: Kerberos key size must be 16 or 32 bytes, got %d", settings.KeySize)
	}
	if settings.KeyDerivation != KeyDerivationOld && settings.KeyDerivation != KeyDerivationNew {
		return fmt.Errorf("nex: unsupported Kerberos key derivation %d", settings.KeyDerivation)
	}
	if settings.TicketVersion > 1 {
		return fmt.Errorf("nex: unsupported ticket version %d", settings.TicketVersion)
	}
	return nil
}

// DeriveKey applies this profile's NEX Kerberos key derivation.
// DeriveKey applies the selected Kerberos source-key derivation algorithm.
func (settings Settings) DeriveKey(password []byte, pid uint64) ([]byte, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	switch settings.KeyDerivation {
	case KeyDerivationOld:
		return DeriveKeyOld(password, pid, 65000, 1024)
	case KeyDerivationNew:
		return DeriveKeyNew(password, pid, 1, 1)
	default:
		return nil, fmt.Errorf("nex: unsupported Kerberos key derivation %d", settings.KeyDerivation)
	}
}
