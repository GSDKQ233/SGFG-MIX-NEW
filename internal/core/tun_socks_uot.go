package core

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"
)

func runTUNUoT(r *bufio.Reader, c net.Conn, up tunUpstream) {
	mode, err := r.ReadByte()
	if err != nil || mode > 1 {
		return
	}
	desired, err := readTunAddr(r, false)
	if err != nil {
		return
	}
	connected := mode == 1
	if connected && !desired.usable() {
		return
	}
	if connected {
		if _, e := netip.ParseAddr(desired.host); e != nil && up.resolve == nil {
			return
		}
	}
	// Non-connect's request destination is a hint (often 0.0.0.0:0).
	// It never supplies a missing destination on a later datagram.
	var pkt [tunMaxDatagram]byte
	readNext := func() (tunAddr, []byte, error) {
		for {
			a := desired
			var err error
			if !connected {
				a, err = readTunAddr(r, true)
				if err != nil || !a.usable() {
					return tunAddr{}, nil, errTUNWire
				}
			}
			var size [2]byte
			if _, err = io.ReadFull(r, size[:]); err != nil {
				return tunAddr{}, nil, err
			}
			n := int(binary.BigEndian.Uint16(size[:]))
			// These lengths cannot be relayed faithfully by this OMHY version.
			// Drop exactly one datagram, retaining synchronization and boundaries.
			if n == 0 || n > len(pkt) {
				if _, err = io.CopyN(io.Discard, r, int64(n)); err != nil {
					return tunAddr{}, nil, err
				}
				continue
			}
			if _, err = io.ReadFull(r, pkt[:n]); err != nil {
				return tunAddr{}, nil, err
			}
			return a, pkt[:n], nil
		}
	}
	// Finish and validate the first requested datagram before opening the
	// upstream. Abandoned prefaces allocate no OMHY association.
	first, data, err := readNext()
	if err != nil {
		return
	}
	if connected {
		if _, e := netip.ParseAddr(desired.host); e != nil {
			// The domain has no corresponding IP in connected response frames.
			// Pin only a TLS-authenticated answer obtained through OMHY. Never
			// learn the source from the first UDP reply or call a system resolver.
			ip, e := up.resolve(desired.host)
			if e != nil || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
				return
			}
			desired.host = ip.String()
			first = desired
		}
	}
	u, err := up.udp()
	if err != nil {
		return
	}
	defer u.Close()
	if u.Send(data, first.String()) != nil || c.SetReadDeadline(time.Now().Add(tunUDPIdle)) != nil {
		return
	}
	stop := func() { _ = c.Close(); _ = u.Close() }
	tunDuplex(func() {
		for {
			a, p, err := readNext()
			if err != nil {
				return
			}
			if u.Send(p, a.String()) != nil {
				return
			}
			// Idle expiry is bidirectional: even one-way active flows stay alive.
			if c.SetReadDeadline(time.Now().Add(tunUDPIdle)) != nil {
				return
			}
		}
	}, func() {
		var frame [1 + 1 + 253 + 2 + 2 + tunMaxDatagram]byte
		for {
			p, from, err := u.Receive()
			if err != nil {
				return
			}
			if len(p) == 0 || len(p) > tunMaxDatagram {
				continue
			}
			a, err := tunSource(from)
			if err != nil || (connected && a != desired) {
				continue
			}
			b := frame[:0]
			if !connected {
				b = appendTunPacketAddr(b, a)
			}
			b = binary.BigEndian.AppendUint16(b, uint16(len(p)))
			b = append(b, p...)
			if c.SetWriteDeadline(time.Now().Add(tunHandshakeTimeout)) != nil || tunWrite(c, b) != nil || c.SetReadDeadline(time.Now().Add(tunUDPIdle)) != nil {
				return
			}
		}
	}, stop)
}
