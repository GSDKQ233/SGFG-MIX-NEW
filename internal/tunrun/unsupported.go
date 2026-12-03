//go:build !windows || !amd64

package tunrun

import (
	"errors"
	"sgfg-ng/internal/tunpolicy"
)

var errUnavailable = errors.New("TUN enforcement is available only on Windows amd64")

type Session struct{}

func Run(tunpolicy.Profile, int, string, string, string) (*Session, error) {
	return nil, errUnavailable
}
func Recover() error                   { return errUnavailable }
func (*Session) Close() error          { return errUnavailable }
func (*Session) Abort() error          { return errUnavailable }
func (*Session) Err() error            { return errUnavailable }
func (*Session) Done() <-chan struct{} { c := make(chan struct{}); close(c); return c }
func VerifyAppImage(string) error      { return errUnavailable }
