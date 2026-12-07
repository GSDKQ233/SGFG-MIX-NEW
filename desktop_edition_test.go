package main

import "testing"

func TestDesktopStartupURLSeparatesNodeStores(t *testing.T) {
	for _, tc := range []struct {
		managed   bool
		arg, want string
	}{
		{true, "", "/?edition=desktop#/manage"},
		{true, "--home", "/?edition=desktop#/manage"},
		{true, "--manage", "/?edition=desktop#/manage"},
		{false, "", "/"},
		{false, "--home", "/#/"},
		{false, "--manage", "/#/manage"},
	} {
		if got := desktopStartupURL([]string{"sgfg.exe", tc.arg}, tc.managed); got != tc.want {
			t.Errorf("managed=%v arg=%q: got %q, want %q", tc.managed, tc.arg, got, tc.want)
		}
	}
}
