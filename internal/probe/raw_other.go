//go:build !linux

package probe

import (
	"errors"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
)

// RawAvailable: raw mode only exists on Linux.
func RawAvailable() bool { return false }

func newRaw(plan Plan, space *cidr.Space) (Engine, error) {
	return nil, errors.New("raw mode is only available on Linux")
}
