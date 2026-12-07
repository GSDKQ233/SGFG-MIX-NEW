package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDesktopCancellationIsAnOutcomeOnlyForElevation(t *testing.T) {
	for _, action := range []string{"start-tun", "stop-tun", "recover", "sync-protected"} {
		result, err := desktopCommandFailure(action, 1223, []byte{0xff}, errors.New("exit status 1223"))
		if err != nil || result != `{"outcome":"elevation-cancelled"}` {
			t.Errorf("%s: %q %v", action, result, err)
		}
	}
	for _, tc := range []struct {
		action string
		code   int
	}{{"start", 1223}, {"stop", 1223}, {"node-test", 1223}, {"start-tun", 5}, {"stop", 1}, {"recover", -1}} {
		if result, err := desktopCommandFailure(tc.action, tc.code, nil, errors.New("operation failed")); result != "" || err == nil {
			t.Errorf("unexpected success or cancellation for %v: %s", tc, result)
		}
	}
}

func TestDesktopCommandErrorsRemainReadableUTF8(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"   未能启动虚拟网卡\r\n", "未能启动虚拟网卡"},
		{strings.Repeat("中", 500), strings.Repeat("中", 366) + "…"},
		{string([]byte{0xb2, 0xd9, 0xd7, 0xf7}), "桌面服务返回了无法读取的错误信息（退出码 5）。请查看当前连接和守护状态。"},
		{"", "操作没有完成（退出码 5）。请查看当前连接和守护状态。"},
	} {
		_, err := desktopCommandFailure("start-tun", 5, []byte(tc.input), errors.New("exit status 5"))
		if err == nil || err.Error() != tc.want || !utf8.ValidString(err.Error()) {
			t.Errorf("wrong UTF-8 message: %v", err)
		}
	}
}

func TestDesktopStopTargetsAreStrictAndModeSpecific(t *testing.T) {
	session, generation := strings.Repeat("a", 32), strings.Repeat("b", 32)
	local := `{"session":"` + session + `"}`
	protected := `{"session":"` + session + `","generation":"` + generation + `"}`
	for _, tc := range []struct {
		action, payload string
		want            []string
	}{
		{"stop", local, []string{"stop", "--local-session", session}},
		{"stop-tun", protected, []string{"stop-tun", session, generation}},
		{"stop-tun", local, nil}, {"stop", protected, nil}, {"start-tun", protected, nil}, {"stop", `{}`, nil},
		{"stop-tun", `{"session":"` + session + `","generation":"--caller-ui"}`, nil},
	} {
		args, err := desktopStopArgs(tc.action, tc.payload)
		if (tc.want == nil) != (err != nil) || !slices.Equal(args, tc.want) {
			t.Errorf("%s: args=%q, err=%v, want=%q", tc.action, args, err, tc.want)
		}
	}
}
