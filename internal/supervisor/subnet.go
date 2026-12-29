package supervisor

import (
	"context"
	"net/netip"
	"strings"

	"corepanel/internal/model"
)

// fakeIPs — диапазон подменных адресов DNS ядра: по нему о настоящей подсети судить нельзя.
var fakeIPs = netip.MustParsePrefix("198.18.0.0/15")

// subnetKey — по чему сравнивать серверы: подсеть /24 (IPv6 /48), а если адрес не узнать — имя.
func subnetKey(ctx context.Context, server string) string {
	addr, err := netip.ParseAddr(server)
	if err != nil {
		ips, lerr := lookupHost(ctx, server)
		if lerr != nil || len(ips) == 0 {
			return strings.ToLower(server)
		}
		// у имени может быть несколько адресов в разном порядке — берём наименьший
		for _, s := range ips {
			if a, perr := netip.ParseAddr(s); perr == nil && (!addr.IsValid() || a.Less(addr)) {
				addr = a
			}
		}
		if !addr.IsValid() || fakeIPs.Contains(addr) {
			return strings.ToLower(server)
		}
	}
	bits := 24
	if addr.Is6() && !addr.Is4In6() {
		bits = 48
	}
	p, _ := addr.Unmap().Prefix(bits)
	return p.String()
}

// otherSubnet — участники группы, чей сервер не в подсети отказавшего узла. Группы и direct остаются.
// nil — отсеивать некого или сравнить не с чем.
func otherSubnet(ctx context.Context, set *model.Settings, members []string, failed string) []string {
	server := map[string]string{}
	for _, n := range set.Nodes {
		server[n.Name] = n.Server
	}
	if server[failed] == "" {
		return nil
	}
	bad := subnetKey(ctx, server[failed])
	var out []string
	for _, m := range members {
		if server[m] == "" || subnetKey(ctx, server[m]) != bad {
			out = append(out, m)
		}
	}
	if len(out) == len(members) {
		return nil
	}
	return out
}
