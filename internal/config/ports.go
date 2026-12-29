// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package config

import (
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

// PortRange is an inclusive destination port interval. A single port has equal endpoints.
type PortRange struct {
	First, Last int
}

// Ports builds an allow-list of individual ports.
func Ports(ports ...int) []PortRange {
	ranges := make([]PortRange, len(ports))
	for i, p := range ports {
		ranges[i] = PortRange{p, p}
	}
	return ranges
}

func (p *PortRange) UnmarshalYAML(n *yaml.Node) error {
	// Preserve YAML integer semantics for existing numeric entries.
	if n.ShortTag() == "!!int" {
		var port int
		if err := n.Decode(&port); err != nil {
			return err
		}
		*p = PortRange{port, port}
		return nil
	}
	first, last, interval := strings.Cut(n.Value, "-")
	if !interval {
		last = first
	}
	lo, errLo := strconv.ParseUint(strings.TrimSpace(first), 10, 16)
	hi, errHi := strconv.ParseUint(strings.TrimSpace(last), 10, 16)
	if n.Kind != yaml.ScalarNode || errLo != nil || errHi != nil {
		return fmt.Errorf("line %d: invalid port %q (expected a number or start-end)", n.Line, n.Value)
	}
	*p = PortRange{int(lo), int(hi)}
	return nil
}

func (p PortRange) MarshalYAML() (any, error) {
	if p.First == p.Last {
		return p.First, nil
	}
	return fmt.Sprintf("%d-%d", p.First, p.Last), nil
}
