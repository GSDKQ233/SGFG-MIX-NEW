package main

import (
	"sgfg-ng/internal/core"
	"sgfg-ng/internal/proxy"
	"sgfg-ng/internal/tunpolicy"
)

// Separate Wails service: there is intentionally no method taking a command,
// engine path, plugin, raw sing-box config or remote rule-set URL.
type TunService struct{ mgr *proxy.Manager }

func (s *TunService) Policy() (string, error) { return s.mgr.SavedPolicy() }
func (s *TunService) Example() string         { return tunpolicy.Example() }
func (s *TunService) Validate(raw string) (string, error) {
	p, e := tunpolicy.Parse(raw)
	if e != nil {
		return "", e
	}
	return p.JSON(), nil
}
func (s *TunService) Preview(raw string, f tunpolicy.Flow) (tunpolicy.Decision, error) {
	p, e := tunpolicy.Parse(raw)
	if e != nil {
		return tunpolicy.Decision{}, e
	}
	return p.Decide(f)
}
func (s *TunService) Save(raw string) (string, error)         { return s.mgr.SaveTUNPolicy(raw) }
func (s *TunService) Rollback() (string, error)               { return s.mgr.RestoreTUNPolicy() }
func (s *TunService) State() proxy.TUNStatus                  { return s.mgr.TUNStatus() }
func (s *TunService) Floor() (core.OMHYSecurityPolicy, error) { return s.mgr.TUNFloor() }
func (s *TunService) SetFloor(f core.OMHYSecurityPolicy, confirm bool) error {
	return s.mgr.SetTUNFloor(f, confirm)
}
func (s *TunService) Start(request proxy.TUNRequest) error { return s.mgr.StartTUN(request) }
func (s *TunService) Stop() error                          { return s.mgr.StopTUN() }
func (s *TunService) Recover(consent bool) error           { return s.mgr.RecoverTUN(consent) }
