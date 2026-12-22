package listener

import (
	"fmt"
	"net"
)

// TrustedProxies are the peers a listener's trusted_proxies names, whose
// forwarding headers it believes. It is built once per listener and never
// changed, so request goroutines share it without locking.
type TrustedProxies struct {
	networks []*net.IPNet
}

// NewTrustedProxies reads trusted_proxies: each entry a CIDR range, or a bare
// address standing for itself alone. It is the one place those entries are
// checked, at config load and at listener start; the error names every entry
// that is neither.
func NewTrustedProxies(entries []string) (TrustedProxies, error) {
	networks := make([]*net.IPNet, 0, len(entries))
	var invalid []string
	for _, entry := range entries {
		if network := parseTrustedProxy(entry); network != nil {
			networks = append(networks, network)
		} else {
			invalid = append(invalid, entry)
		}
	}
	if len(invalid) > 0 {
		return TrustedProxies{}, fmt.Errorf("invalid trusted_proxies entries: %v", invalid)
	}
	return TrustedProxies{networks: networks}, nil
}

// parseTrustedProxy is the network one entry names, or nil.
func parseTrustedProxy(entry string) *net.IPNet {
	if _, network, err := net.ParseCIDR(entry); err == nil {
		return network
	}
	ip := net.ParseIP(entry)
	switch {
	case ip == nil:
		return nil
	case ip.To4() != nil:
		// From the IPv4 form: an IPv4-mapped address such as "::ffff:10.0.0.5"
		// would otherwise be read as a /32 of the IPv6 space.
		return &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)}
	default:
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
	}
}

// Empty reports whether the listener trusts no proxy.
func (t TrustedProxies) Empty() bool { return len(t.networks) == 0 }

// Contains reports whether ip is in one of the trusted ranges.
func (t TrustedProxies) Contains(ip net.IP) bool {
	for _, network := range t.networks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
