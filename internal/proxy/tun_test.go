package proxy

import (
	"os"
	"path/filepath"
	"sgfg-ng/internal/core"
	"sgfg-ng/internal/tunpolicy"
	"strings"
	"testing"
)

func TestTUNPolicyStoreAndRollbackNoSecrets(t *testing.T) {
	m := NewManager()
	m.settingsPath = filepath.Join(t.TempDir(), "settings.json")
	orig, e := m.SavedPolicy()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.SaveTUNPolicy(tunpolicy.Example()); e != nil {
		t.Fatal(e)
	}
	if _, e = m.SaveTUNPolicy(`{"version":1,"default":"direct","rules":[]}`); e == nil {
		t.Fatal("unsafe saved")
	}
	got, e := m.RestoreTUNPolicy()
	if e != nil || got != orig {
		t.Fatal(e, got)
	}
	if _, e = os.Stat(m.policyPath() + ".security"); !os.IsNotExist(e) {
		t.Fatal("policy modified security")
	}
}
func TestTUNPersistentFloor(t *testing.T) {
	m := NewManager()
	m.settingsPath = filepath.Join(t.TempDir(), "settings.json")
	strict := core.OMHYSecurityPolicy{RequirePQC: true, RequireMLDSA: true}
	if e := m.SetTUNFloor(strict, false); e != nil {
		t.Fatal(e)
	}
	if _, e := m.SaveTUNPolicy(tunpolicy.Example()); e != nil {
		t.Fatal(e)
	}
	if got, e := m.TUNFloor(); e != nil || got != strict {
		t.Fatal(got, e)
	}
	if e := m.SetTUNFloor(core.OMHYSecurityPolicy{}, false); e == nil {
		t.Fatal("lock silently weakened")
	}
	if e := m.SetTUNFloor(core.OMHYSecurityPolicy{}, true); e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{"null", "{}", `{"version":1,"requirePQC":true,"pqcGroup":"","requireMLDSA":false,"requirePQC":false}`, `{"version":1,"requirePQC":true,"pqcGroup":"","requireMldsa":false}`, `{"version":1,"requirePQC":true,"pqcGroup":null,"requireMLDSA":false}`, `{"version":2,"requirePQC":true,"pqcGroup":"","requireMLDSA":false}`} {
		if _, e := decodeFloor([]byte(raw)); e == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
func TestStaleTUNHoldDoesNotEnableLegacy(t *testing.T) {
	m := NewManager()
	p := filepath.Join(t.TempDir(), "settings.json")
	m.settingsPath = p
	if e := m.setTUNMarker(true); e != nil {
		t.Fatal(e)
	}
	fresh := NewManager()
	if e := fresh.loadSettings(p); e != nil {
		t.Fatal(e)
	}
	if status := fresh.TUNStatus(); !status.RecoverySuggested || status.Active {
		t.Fatalf("stale marker should only suggest recovery: %+v", status)
	}
	if !fresh.tunQuarantine || fresh.PingSelected().Err == "" || fresh.SelectTransport("omhy-direct").Err == "" || fresh.Connect() == nil {
		t.Fatal("unguarded fallback")
	}
	if e := fresh.setTUNMarker(false); e != nil {
		t.Fatal(e)
	}
}
func TestTUNDefaultOff(t *testing.T) {
	if tunpolicy.LabEnabled {
		t.Skip("isolated acceptance build")
	}
	m := NewManager()
	if e := m.StartTUN(TUNRequest{Consent: true}); e == nil || !strings.Contains(e.Error(), "不能启动 TUN") {
		t.Fatal(e)
	}
	if m.tun != nil || m.tunQuarantine {
		t.Fatal("mutated network state")
	}
}
