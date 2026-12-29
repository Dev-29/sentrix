package enrich

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"sentrix/internal/schema"
	"sentrix/internal/store/postgres"
)

// assets rates events by the host they happened on.
func assets(lists *postgres.Lists) func(context.Context) (lookup, error) {
	return whenChanged(lists.AssetsVersion, func(ctx context.Context) (lookup, error) {
		all, err := lists.Assets(ctx)
		if err != nil {
			return nil, err
		}
		criticality := make(map[string]string, len(all))
		for _, a := range all {
			criticality[a.HostName] = a.Criticality
		}
		return func(ev *schema.Event) error {
			ev.AssetCriticality = criticality[strings.ToLower(ev.HostName)]
			return nil
		}, nil
	})
}

// threats marks events whose source or destination address is on a feed.
func threats(lists *postgres.Lists) func(context.Context) (lookup, error) {
	return whenChanged(lists.IndicatorsVersion, func(ctx context.Context) (lookup, error) {
		all, err := lists.Indicators(ctx)
		if err != nil {
			return nil, err
		}
		return newNetworks(all).mark, nil
	})
}

// whenChanged calls load only if the version is a new one.
func whenChanged(version func(context.Context) (string, error), load func(context.Context) (lookup, error)) func(context.Context) (lookup, error) {
	loaded := "" // a version is never empty
	return func(ctx context.Context) (lookup, error) {
		// Read first: if an import comes in between, the next call loads it again.
		v, err := version(ctx)
		if err != nil || v == loaded {
			return nil, err
		}
		f, err := load(ctx)
		if err != nil {
			return nil, err
		}
		loaded = v
		return f, nil
	}
}

// networks finds the narrowest network that contains an address.
type networks struct {
	indicators map[netip.Prefix]postgres.Indicator
	bits4      []int // the lengths in use, longest first
	bits6      []int
}

func newNetworks(all []postgres.Indicator) networks {
	n := networks{indicators: make(map[netip.Prefix]postgres.Indicator, len(all))}
	for _, x := range all {
		if same, ok := n.indicators[x.Network]; ok { // on more than one feed
			same.Feed += ", " + x.Feed
			if same.Description == "" {
				same.Description = x.Description
			}
			n.indicators[x.Network] = same
			continue
		}
		n.indicators[x.Network] = x
		bits := &n.bits6
		if x.Network.Addr().Is4() {
			bits = &n.bits4
		}
		if !slices.Contains(*bits, x.Network.Bits()) {
			*bits = append(*bits, x.Network.Bits())
		}
	}
	for _, bits := range [][]int{n.bits4, n.bits6} {
		slices.SortFunc(bits, func(a, b int) int { return b - a })
	}
	return n
}

func (n networks) find(ip netip.Addr) (postgres.Indicator, bool) {
	ip = ip.Unmap()
	bits := n.bits6
	if ip.Is4() {
		bits = n.bits4
	}
	for _, b := range bits {
		network, err := ip.Prefix(b)
		if err != nil {
			continue
		}
		if x, ok := n.indicators[network]; ok {
			return x, true
		}
	}
	return postgres.Indicator{}, false
}

func (n networks) mark(ev *schema.Event) error {
	for _, side := range []struct {
		field string
		ip    *netip.Addr
	}{{"source.ip", ev.SourceIP}, {"destination.ip", ev.DestinationIP}} {
		if side.ip == nil {
			continue
		}
		x, ok := n.find(*side.ip)
		if !ok {
			continue
		}
		ev.ThreatMatch = true
		ev.Attributes[schema.ThreatPrefix+"field"] = side.field
		ev.Attributes[schema.ThreatPrefix+"indicator"] = x.Network.String()
		ev.Attributes[schema.ThreatPrefix+"feed"] = x.Feed
		if x.Description != "" {
			ev.Attributes[schema.ThreatPrefix+"description"] = x.Description
		}
		return nil
	}
	return nil
}
