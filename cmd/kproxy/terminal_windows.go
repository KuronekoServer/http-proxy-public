// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package main

import (
	"golang.org/x/sys/windows"
	"os"
)

func hideInput(f *os.File) (func(), error) {
	fd := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(fd, &mode); err != nil {
		if err == windows.ERROR_INVALID_HANDLE {
			return nil, nil
		}
		return nil, err
	}
	if err := windows.SetConsoleMode(fd, mode&^windows.ENABLE_ECHO_INPUT); err != nil {
		return nil, err
	}
	return func() { _ = windows.SetConsoleMode(fd, mode) }, nil
}
