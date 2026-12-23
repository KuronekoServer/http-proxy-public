// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

//go:build linux

package accesslog

import "golang.org/x/sys/unix"

func freePercent(dir string) float64 {
	var st unix.Statfs_t
	if unix.Statfs(dir, &st) != nil || st.Blocks == 0 {
		return 100
	}
	return 100 * float64(st.Bavail) / float64(st.Blocks)
}
