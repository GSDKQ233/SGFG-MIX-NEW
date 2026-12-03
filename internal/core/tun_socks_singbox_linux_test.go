//go:build linux

package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Actual pinned sing-box with direct (NOT TUN) inbounds on 127.0.0.1.
// Only the two test-owned echo destinations can be dialled by the fake
// OMHY implementation. No OS route, DNS configuration, admin or public node.
// The opt-in binary must be the verified upstream Linux v1.14.7 executable.
func TestTUNSingBox1147LoopbackInterop(t *testing.T) {
	bin := os.Getenv("SGFG_TEST_SING_BOX")
	if bin == "" {
		t.Skip("set SGFG_TEST_SING_BOX to the verified pinned Linux binary")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("SGFG_TEST_SING_BOX must be an absolute path")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	v, err := exec.CommandContext(ctx, bin, "version").Output()
	if err != nil || !strings.HasPrefix(string(v), "sing-box version 1.14.7\n") {
		t.Fatalf("require sing-box 1.14.7: %v", err)
	}

	listenTCP := func() *net.TCPListener {
		ln, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		return ln
	}
	listenUDP := func() *net.UDPConn {
		u, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		return u
	}
	tEcho, uEcho, bridge := listenTCP(), listenUDP(), listenTCP()
	defer tEcho.Close()
	defer uEcho.Close()
	defer bridge.Close()
	udpAddr := uEcho.LocalAddr().(*net.UDPAddr)
	var tcpCalls, udpCalls, udpSends atomic.Int32
	go func() {
		for {
			c, e := tEcho.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); _ = c.SetDeadline(time.Now().Add(5 * time.Second)); _, _ = io.Copy(c, c) }()
		}
	}()
	go func() {
		var p [4096]byte
		for {
			n, a, e := uEcho.ReadFromUDP(p[:])
			if e != nil {
				return
			}
			_, _ = uEcho.WriteToUDP(p[:n], a)
		}
	}()
	up := tunUpstream{
		tcp: func(a string) (net.Conn, error) {
			if a != tEcho.Addr().String() {
				return nil, errors.New("test refused a non-echo TCP target")
			}
			tcpCalls.Add(1)
			return net.DialTimeout("tcp4", tEcho.Addr().String(), time.Second)
		}, udp: func() (tunDatagrams, error) {
			udpCalls.Add(1)
			conn, e := net.DialUDP("udp4", nil, udpAddr)
			if e != nil {
				return nil, e
			}
			return &tunLocalEchoDatagrams{conn: conn, addr: udpAddr.String(), sends: &udpSends}, nil
		},
	}
	var wg sync.WaitGroup
	bridgeDone := make(chan struct{})
	go func() {
		defer close(bridgeDone)
		for {
			c, e := bridge.Accept()
			if e != nil {
				return
			}
			wg.Add(1)
			go func() { defer wg.Done(); runTUNSOCKS(c, up, tunTestSecret) }()
		}
	}()
	defer func() { _ = bridge.Close(); <-bridgeDone; wg.Wait() }()

	tProbe, uProbe := listenTCP(), listenUDP()
	tPort := tProbe.Addr().(*net.TCPAddr).Port
	uPort := uProbe.LocalAddr().(*net.UDPAddr).Port
	tTarget, uTarget := tProbe.Addr().String(), uProbe.LocalAddr().String()
	_ = tProbe.Close()
	_ = uProbe.Close()
	type obj = map[string]any
	cfg := obj{"log": obj{"level": "warn"}, "inbounds": []obj{
		{"type": "direct", "tag": "tc", "network": "tcp", "listen": "127.0.0.1", "listen_port": tPort, "override_address": "127.0.0.1", "override_port": tEcho.Addr().(*net.TCPAddr).Port},
		{"type": "direct", "tag": "ud", "network": "udp", "listen": "127.0.0.1", "listen_port": uPort, "override_address": "127.0.0.1", "override_port": udpAddr.Port},
	}, "outbounds": []obj{{"type": "socks", "tag": "only", "server": "127.0.0.1", "server_port": bridge.Addr().(*net.TCPAddr).Port, "version": "5", "username": "sgfg", "password": tunTestSecret, "udp_over_tcp": obj{"enabled": true, "version": 2}}}, "route": obj{"final": "only"}}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "test.json")
	b, e := json.Marshal(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(cfgPath, b, 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(ctx, bin, "run", "-c", cfgPath)
	cmd.Dir = dir
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(strings.ReplaceAll(logs.String(), tunTestSecret, "[redacted]"))
		}
	}()

	var c net.Conn
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		c, err = net.DialTimeout("tcp4", tTarget, 150*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil {
		t.Fatal("sing-box TCP inbound did not open", err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	tsWrite(t, c, []byte("actual sing-box TCP echo"))
	tsWant(t, c, []byte("actual sing-box TCP echo"))
	_ = c.Close()
	d, err := net.DialTimeout("udp4", uTarget, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	_ = d.SetDeadline(time.Now().Add(4 * time.Second))
	for _, p := range [][]byte{[]byte("first actual sing-box UoT echo"), bytes.Repeat([]byte("large"), 250), []byte("third frame")} {
		tsWrite(t, d, p)
		var received [4096]byte
		n, e := d.Read(received[:])
		if e != nil || !bytes.Equal(received[:n], p) {
			t.Fatalf("UDP echo mismatch %d / %d: %v", n, len(p), e)
		}
	}
	if tcpCalls.Load() < 1 || udpCalls.Load() != 1 || udpSends.Load() != 3 {
		t.Fatalf("unexpected authenticated upstream calls: tcp=%d udp=%d frames=%d", tcpCalls.Load(), udpCalls.Load(), udpSends.Load())
	}
}

type tunLocalEchoDatagrams struct {
	conn  *net.UDPConn
	addr  string
	sends *atomic.Int32
}

func (e *tunLocalEchoDatagrams) Send(p []byte, a string) error {
	if a != e.addr {
		return errors.New("test refused a non-echo UDP target")
	}
	_, err := e.conn.Write(p)
	if err == nil {
		e.sends.Add(1)
	}
	return err
}
func (e *tunLocalEchoDatagrams) Receive() ([]byte, string, error) {
	p := make([]byte, 4096)
	n, err := e.conn.Read(p)
	return p[:n], e.addr, err
}
func (e *tunLocalEchoDatagrams) Close() error { return e.conn.Close() }
