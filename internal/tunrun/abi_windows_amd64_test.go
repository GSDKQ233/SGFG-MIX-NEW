//go:build windows && amd64

package tunrun

import (
	"testing"
	"unsafe"
)

func TestWFPAMD64SDKLayout(t *testing.T) {
	s := fwfilter{}
	for _, v := range []struct {
		name      string
		got, want uintptr
	}{
		{"filter", unsafe.Sizeof(s), 200}, {"session", unsafe.Sizeof(fwsession{}), 72}, {"provider", unsafe.Sizeof(fwprovider{}), 64}, {"sublayer", unsafe.Sizeof(fwsub{}), 72}, {"condition", unsafe.Sizeof(condition{}), 40}, {"condUnion", unsafe.Offsetof(condition{}.value), 24},
		{"providerKey", unsafe.Offsetof(s.provider), 40}, {"layer", unsafe.Offsetof(s.layer), 64}, {"weight", unsafe.Offsetof(s.weight), 96}, {"conditions", unsafe.Offsetof(s.conds), 120}, {"action", unsafe.Offsetof(s.action), 128}, {"context", unsafe.Offsetof(s.context), 152}, {"effective", unsafe.Offsetof(s.effective), 184},
	} {
		if v.got != v.want {
			t.Errorf("%s: got %d, want %d", v.name, v.got, v.want)
		}
	}
}
