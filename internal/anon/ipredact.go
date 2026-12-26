package anon

import (
	"io"
	"net"
	"sort"
	"strings"
)

// IPRedactor replaces exact local interface IP addresses with [REDACTED-IP].
// The interface list is held only in memory and never persisted.
type IPRedactor struct {
	ips []string
}

func NewIPRedactor(ifaceAddrs []net.Addr) *IPRedactor {
	seen := map[string]bool{}
	var ips []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if i := strings.IndexByte(raw, '%'); i >= 0 {
			raw = raw[:i]
		}
		ip := net.ParseIP(raw)
		if ip == nil {
			return
		}
		key := ip.String()
		if seen[key] {
			return
		}
		seen[key] = true
		ips = append(ips, key)
	}
	for _, addr := range ifaceAddrs {
		if addr == nil {
			continue
		}
		switch v := addr.(type) {
		case *net.IPNet:
			if v != nil && v.IP != nil {
				add(v.IP.String())
			}
		case *net.IPAddr:
			if v != nil && v.IP != nil {
				add(v.IP.String())
			}
		default:
			add(addr.String())
		}
	}
	// Replace longer (IPv6) addresses first so an IPv4 suffix cannot split them.
	sort.SliceStable(ips, func(i, j int) bool { return len(ips[i]) > len(ips[j]) })
	return &IPRedactor{ips: ips}
}

func (r *IPRedactor) Redact(s string) string {
	if r == nil || len(r.ips) == 0 {
		return s
	}
	for _, ip := range r.ips {
		s = strings.ReplaceAll(s, ip, "[REDACTED-IP]")
	}
	return s
}

func (r *IPRedactor) RedactBytes(p []byte) []byte {
	if r == nil {
		return p
	}
	return []byte(r.Redact(string(p)))
}

type ByteRedactor func([]byte) []byte

// RedactingWriter applies an ordered chain of byte redactors before writing to
// Inner. It never retains or logs the bytes it rewrites.
type RedactingWriter struct {
	Inner     io.Writer
	Redactors []ByteRedactor
}

func NewRedactingWriter(inner io.Writer, redactors ...ByteRedactor) *RedactingWriter {
	return &RedactingWriter{Inner: inner, Redactors: append([]ByteRedactor(nil), redactors...)}
}

func (w *RedactingWriter) Write(p []byte) (int, error) {
	if w == nil || w.Inner == nil {
		return len(p), nil
	}
	out := append([]byte(nil), p...)
	for _, r := range w.Redactors {
		if r != nil {
			out = r(out)
		}
	}
	if _, err := w.Inner.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// LocalIPRedactor enumerates the host's current interface addresses in memory
// (never persisted) and returns a redactor for them.
func LocalIPRedactor() *IPRedactor {
	ifaces, err := net.Interfaces()
	if err != nil {
		return NewIPRedactor(nil)
	}
	var addrs []net.Addr
	for _, iface := range ifaces {
		list, aerr := iface.Addrs()
		if aerr != nil {
			continue
		}
		addrs = append(addrs, list...)
	}
	return NewIPRedactor(addrs)
}

// ExactValueByteRedactor returns a byte redactor that replaces exact
// occurrences of value with [REDACTED-SECRET]. Empty value is a no-op.
func ExactValueByteRedactor(value string) ByteRedactor {
	if value == "" {
		return func(p []byte) []byte { return p }
	}
	return func(p []byte) []byte {
		return []byte(strings.ReplaceAll(string(p), value, "[REDACTED-SECRET]"))
	}
}
