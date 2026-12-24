// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"

	"github.com/YurilLAB/coraza/carnical/crs"
)

// version is set with -ldflags "-X main.version=..." by builds that have no version control information.
var version string

// carnicalVersion names the build: the version it was given, else the one Go recorded from the commit.
func carnicalVersion(given string, info *debug.BuildInfo) string {
	if given != "" {
		return given
	}
	if info != nil {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return v
		}
		revision, modified := "", ""
		for _, s := range info.Settings {
			switch {
			case s.Key == "vcs.revision":
				revision = s.Value
			case s.Key == "vcs.modified" && s.Value == "true":
				modified = "+dirty"
			}
		}
		if revision != "" {
			return revision + modified
		}
	}
	return "(unversioned build)"
}

func writeVersion(w io.Writer) error {
	rules, err := crs.Info()
	if err != nil {
		return err
	}
	build, _ := debug.ReadBuildInfo()
	_, err = fmt.Fprintf(w, "Carnical %s (%s)\nOWASP CRS %s (archive sha256 %s, signed by %s)\n", carnicalVersion(version, build),
		runtime.Version(), rules.Version, rules.ArchiveSHA256, rules.SignerFingerprint)
	return err
}
