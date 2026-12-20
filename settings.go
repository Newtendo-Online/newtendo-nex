package nex

import "fmt"

// Settings controls the NEX wire-format choices that vary between versions.
// The Switch V1 profile is used by NewWriter and NewReader by default.
type Settings struct {
	PIDSize         uint8
	KerberosKeySize uint8
	TicketVersion   uint8
	StructHeader    bool
}

// SwitchV1Settings returns the standard codec profile used by Switch PRUDPLite.
func SwitchV1Settings() Settings {
	return Settings{
		PIDSize:         8,
		KerberosKeySize: 16,
		TicketVersion:   1,
		StructHeader:    true,
	}
}

// Validate checks that the selected wire-format settings are supported.
func (settings Settings) Validate() error {
	if settings.PIDSize != 4 && settings.PIDSize != 8 {
		return fmt.Errorf("nex: PID size must be 4 or 8 bytes, got %d", settings.PIDSize)
	}
	if settings.KerberosKeySize != 8 && settings.KerberosKeySize != 16 && settings.KerberosKeySize != 32 {
		return fmt.Errorf("nex: Kerberos key size must be 8, 16, or 32 bytes, got %d", settings.KerberosKeySize)
	}
	if settings.TicketVersion > 1 {
		return fmt.Errorf("nex: unsupported ticket version %d", settings.TicketVersion)
	}
	return nil
}
