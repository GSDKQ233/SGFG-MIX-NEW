package filterhelper

import (
	"errors"
	"time"
)

// Loss of the GUI, the pipe, or the engine is NOT a graceful disconnect.
// Abort must retain this product's independent quarantine until explicit recovery.
func serveTUN(w *wire, m message, start tunOp) error {
	s, e := start(m)
	if e != nil {
		_ = w.send(message{Type: "error", Text: e.Error()})
		return e
	}
	graceful := false
	defer func() {
		if !graceful {
			_ = s.Abort()
		}
	}()
	if e = w.send(message{Type: "ready"}); e != nil {
		return e
	}
	stopMonitor := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		select {
		case <-stopMonitor:
		case <-s.Done():
			_ = w.Close()
		}
	}()
	stoppedMonitor := false
	stop := func() {
		if !stoppedMonitor {
			close(stopMonitor)
			<-exited
			stoppedMonitor = true
		}
	}
	defer stop()
	for {
		msg, err := w.receive(15 * time.Second)
		if err != nil {
			return errors.Join(err, s.Err())
		}
		switch msg.Type {
		case "ping":
			if err := w.send(message{Type: "pong"}); err != nil {
				return err
			}
		case "stop":
			// Do not turn a simultaneous engine failure into an implicit release.
			select {
			case <-s.Done():
				return errors.New("TUN 意外退出，隔离规则可能还在")
			default:
			}
			stop()
			err := s.Close()
			graceful = err == nil
			r := message{Type: "stopped"}
			if err != nil {
				r.Text = err.Error()
			}
			return errors.Join(err, w.send(r))
		default:
			return errors.New("无效 TUN 控制请求")
		}
	}
}

type recoveryDone struct{}

func (recoveryDone) Close() error          { return nil }
func (recoveryDone) Abort() error          { return nil }
func (recoveryDone) Done() <-chan struct{} { return nil }
func (recoveryDone) Err() error            { return nil }
