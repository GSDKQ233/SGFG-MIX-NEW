//go:build !windows

package ping

import "errors"

// There is deliberately no external ping utility or OS network fallback.
func Ping(string, int) (int, error) {
	return 0, errors.New("ICMP probing is only supported on Windows")
}
