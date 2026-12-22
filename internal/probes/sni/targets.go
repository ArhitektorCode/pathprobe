package sni

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const DefaultMaxHosts = 1024

// Target represents a normalized scan destination.
type Target struct {
	DialHost string
	Port     int
	SNI      string
	IsIP     bool
}

// ParseTargets expands raw CLI arguments (domains, host:port, IPs, CIDRs) into deduplicated targets.
func ParseTargets(inputs []string, defaultPort, maxHosts int) ([]Target, error) {
	if defaultPort <= 0 || defaultPort > 65535 {
		return nil, fmt.Errorf("invalid default port %d", defaultPort)
	}
	if maxHosts <= 0 {
		maxHosts = DefaultMaxHosts
	}

	seen := make(map[string]struct{})
	var out []Target

	add := func(t Target) error {
		key := fmt.Sprintf("%s|%d|%s", t.DialHost, t.Port, t.SNI)
		if _, exists := seen[key]; exists {
			return nil
		}
		if len(out) >= maxHosts {
			return fmt.Errorf("target count exceeds limit of %d hosts (narrow CIDR or raise --max-hosts)", maxHosts)
		}
		seen[key] = struct{}{}
		out = append(out, t)
		return nil
	}

	for _, raw := range inputs {
		item := strings.TrimSpace(raw)
		if item == "" || strings.HasPrefix(item, "#") {
			continue
		}

		// Handle CIDRs before single-target parsing, while allowing domain/path inputs like example.com/foo.
		if !strings.Contains(item, "://") {
			if beforeSlash, _, hasSlash := strings.Cut(item, "/"); hasSlash {
				if _, isIP := netip.ParseAddr(beforeSlash); isIP == nil {
					prefix, err := netip.ParsePrefix(item)
					if err != nil {
						return nil, fmt.Errorf("invalid CIDR %q: %w", item, err)
					}
					expanded, err := expandPrefix(prefix.Masked(), maxHosts-len(out))
					if err != nil {
						return nil, fmt.Errorf("CIDR %q: %w", item, err)
					}
					for _, ip := range expanded {
						if err := add(Target{
							DialHost: ip.String(),
							Port:     defaultPort,
							IsIP:     true,
						}); err != nil {
							return nil, err
						}
					}
					continue
				}
			}
		}

		t, err := parseSingleTarget(item, defaultPort)
		if err != nil {
			return nil, err
		}
		if err := add(t); err != nil {
			return nil, err
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("no valid targets provided")
	}
	return out, nil
}

// LoadTargetsFromFile reads one target per line, ignoring empty lines and '#' comments.
func LoadTargetsFromFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open targets file: %w", err)
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read targets file: %w", err)
	}
	return lines, nil
}

func parseSingleTarget(item string, defaultPort int) (Target, error) {
	// Strip URL scheme/path if the user pasted an HTTPS URL.
	if strings.Contains(item, "://") {
		u, err := url.Parse(item)
		if err != nil || u.Host == "" {
			return Target{}, fmt.Errorf("invalid target URL %q", item)
		}
		item = u.Host
	} else if idx := strings.IndexByte(item, '/'); idx >= 0 {
		item = item[:idx]
	}

	host := item
	port := defaultPort

	// Bare IPv4 or IPv6 literal without brackets/port.
	if addr, err := netip.ParseAddr(item); err == nil {
		return Target{
			DialHost: addr.String(),
			Port:     port,
			IsIP:     true,
		}, nil
	}

	// Bracketed IPv6 literal without port (e.g. [2001:db8::1] or extracted from https://[2001:db8::1]/).
	if strings.HasPrefix(item, "[") && strings.HasSuffix(item, "]") {
		unwrapped := item[1 : len(item)-1]
		addr, err := netip.ParseAddr(unwrapped)
		if err != nil {
			return Target{}, fmt.Errorf("invalid bracketed IP target %q", item)
		}
		return Target{
			DialHost: addr.String(),
			Port:     port,
			IsIP:     true,
		}, nil
	}

	if strings.Contains(item, ":") {
		h, pStr, err := net.SplitHostPort(item)
		if err != nil {
			return Target{}, fmt.Errorf("invalid host:port target %q: %w", item, err)
		}
		pNum, pErr := strconv.Atoi(pStr)
		if pErr != nil || pNum <= 0 || pNum > 65535 {
			return Target{}, fmt.Errorf("invalid port in target %q", item)
		}
		host = h
		port = pNum
	}

	host = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return Target{}, fmt.Errorf("empty host in target %q", item)
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		return Target{
			DialHost: addr.String(),
			Port:     port,
			IsIP:     true,
		}, nil
	}

	host = strings.ToLower(host)
	return Target{
		DialHost: host,
		Port:     port,
		SNI:      host,
		IsIP:     false,
	}, nil
}

func expandPrefix(prefix netip.Prefix, limit int) ([]netip.Addr, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("host limit reached")
	}

	bits := prefix.Bits()
	addrBits := prefix.Addr().BitLen()
	hostBits := addrBits - bits

	// Guard against oversized prefixes before iterating.
	if hostBits > 20 || (1<<hostBits) > limit+2 {
		return nil, fmt.Errorf("prefix /%d exceeds remaining host limit of %d", bits, limit)
	}

	var all []netip.Addr
	for addr := prefix.Addr(); prefix.Contains(addr); addr = addr.Next() {
		all = append(all, addr)
		if !addr.Next().IsValid() {
			break
		}
	}

	// Skip IPv4 network and broadcast addresses for standard subnets (/30 and wider).
	if prefix.Addr().Is4() && bits <= 30 && len(all) > 2 {
		all = all[1 : len(all)-1]
	}

	if len(all) > limit {
		return nil, fmt.Errorf("prefix /%d expands to %d hosts, exceeding limit %d", bits, len(all), limit)
	}
	return all, nil
}
