// SPDX-License-Identifier: Apache-2.0

package main

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestCarnicalVersion(t *testing.T) {
	revision := []debug.BuildSetting{{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: "abc123"}}
	for _, tc := range []struct {
		name, given string
		info        *debug.BuildInfo
		want        string
	}{
		{"given at build time", "v1.2.3", &debug.BuildInfo{Main: debug.Module{Version: "v0.0.1"}}, "v1.2.3"},
		{"recorded by Go", "", &debug.BuildInfo{Main: debug.Module{Version: "v0.0.1"}, Settings: revision}, "v0.0.1"},
		{"commit only", "", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: revision}, "abc123"},
		{"changed since the commit", "", &debug.BuildInfo{Settings: append(revision[:2:2], debug.BuildSetting{Key: "vcs.modified", Value: "true"})}, "abc123+dirty"},
		{"nothing recorded", "", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "(unversioned build)"},
		{"no build information", "", nil, "(unversioned build)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := carnicalVersion(tc.given, tc.info); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	var out strings.Builder
	if err := writeVersion(&out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "Carnical ") || !strings.HasPrefix(lines[1], "OWASP CRS ") {
		t.Fatalf("unexpected output:\n%s", out.String())
	}
}
