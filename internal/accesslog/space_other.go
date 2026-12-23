// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

//go:build !linux

package accesslog

func freePercent(string) float64 { return 100 }
