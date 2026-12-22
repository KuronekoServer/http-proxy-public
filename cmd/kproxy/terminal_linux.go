// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package main

import (
	"golang.org/x/sys/unix"
	"os"
)

func hideInput(f *os.File) (func(), error) {
	fd := int(f.Fd())
	mode, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err == unix.ENOTTY {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	quiet := *mode
	quiet.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, mode) }, nil
}
