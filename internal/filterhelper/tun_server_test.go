package filterhelper

import (
	"errors"
	"net"
	"sgfg-ng/internal/tunpolicy"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeTUN struct {
	done         chan struct{}
	close, abort atomic.Int32
}

func (f *fakeTUN) Close() error          { f.close.Add(1); return nil }
func (f *fakeTUN) Abort() error          { f.abort.Add(1); return nil }
func (f *fakeTUN) Err() error            { return errors.New("simulated crash") }
func (f *fakeTUN) Done() <-chan struct{} { return f.done }
func TestTUNControlOwnership(t *testing.T) {
	for _, scenario := range []string{"stop", "gui-crash", "engine-crash"} {
		t.Run(scenario, func(t *testing.T) {
			gui, helper := net.Pipe()
			s := &fakeTUN{done: make(chan struct{})}
			done := make(chan error, 1)
			p := tunpolicy.Initial()
			go func() { done <- serveMode(helper, 7, nil, func(message) (tunSession, error) { return s, nil }) }()
			c, e := startClient(gui, message{Type: "tun-start", Policy: &p, Secret: strings.Repeat("a", 64), Endpoint: "192.0.2.9:10520", Port: 4567}, nil)
			if e != nil {
				t.Fatal(e)
			}
			switch scenario {
			case "stop":
				if e = c.Close(); e != nil {
					t.Fatal(e)
				}
			case "gui-crash":
				gui.Close()
			case "engine-crash":
				close(s.done)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("hung")
			}
			<-c.Done()
			if scenario == "stop" && (s.close.Load() != 1 || s.abort.Load() != 0) || scenario != "stop" && (s.abort.Load() != 1 || s.close.Load() != 0) {
				t.Fatal("wrong release ownership", s.close.Load(), s.abort.Load())
			}
		})
	}
}
func TestNoArbitraryHelperFields(t *testing.T) {
	p := tunpolicy.Initial()
	p.Rules = []tunpolicy.Rule{{ID: "app", Kind: "process", Value: `C:\x.exe`, Action: "direct"}}
	for _, m := range []message{{Type: "tun-recover", Names: []string{"x.exe"}}, {Type: "tun-start", Port: 33, Endpoint: "192.0.2.1:44", Policy: &p, Secret: strings.Repeat("a", 64)}, {Type: "start", Endpoint: "192.0.2.1:44", Port: 7788, Names: []string{"app.exe"}}} {
		if validateStart(m) == nil {
			t.Fatal("accepted", m.Type)
		}
	}
}
