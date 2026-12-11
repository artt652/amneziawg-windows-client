package conf

import (
	"strconv"
	"strings"

	"github.com/amnezia-vpn/amneziawg-windows/v3/l18n"
)

// Settings of the built-in wg-obfuscator client, kept in [Interface] as
// ObfuscatorKey / ObfuscatorMasking / ObfuscatorMaxDummy (same names as the
// Android fork), and passed to the tunnel service as obfuscator_* UAPI lines.

const (
	obfuscatorKeyMaxLen   = 255
	obfuscatorMaxDummyMax = 1024
)

func validateObfuscatorKey(v string) error {
	if len(v) > obfuscatorKeyMaxLen || strings.ContainsAny(v, "=\r\n") {
		return &ParseError{l18n.Sprintf("Invalid obfuscator key"), v}
	}
	return nil
}

func parseObfuscatorMasking(v string) (string, error) {
	switch m := strings.ToUpper(strings.TrimSpace(v)); m {
	case "NONE", "STUN", "AUTO":
		return m, nil
	}
	return "", &ParseError{l18n.Sprintf("Obfuscator masking must be NONE, STUN or AUTO"), v}
}

func validateObfuscatorMaxDummy(v string) error {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 || n > obfuscatorMaxDummyMax {
		return &ParseError{l18n.Sprintf("Obfuscator max dummy must be between 0 and 1024"), v}
	}
	return nil
}

func isOffValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "off", "false", "no":
		return true
	}
	return false
}

func isNeutralHeader(v, neutral string) bool {
	v = strings.TrimSpace(v)
	return v == "" || v == neutral
}

// usesAwgObfuscation reports whether any AmneziaWG transformation is on.
// wg-obfuscator only recognizes standard WireGuard headers.
func (i *Interface) usesAwgObfuscation() bool {
	return i.JunkPacketCount > 0 ||
		i.InitPacketJunkSize > 0 || i.ResponsePacketJunkSize > 0 ||
		i.CookieReplyPacketJunkSize > 0 || i.TransportPacketJunkSize > 0 ||
		!isNeutralHeader(i.InitPacketMagicHeader, "1") ||
		!isNeutralHeader(i.ResponsePacketMagicHeader, "2") ||
		!isNeutralHeader(i.UnderloadPacketMagicHeader, "3") ||
		!isNeutralHeader(i.TransportPacketMagicHeader, "4") ||
		len(i.IPackets) > 0 ||
		!i.HeaderProtectionKey.IsZero() ||
		!isOffValue(i.ContentPaddingAddition) || !isOffValue(i.RandomTrailers)
}

func (i *Interface) checkObfuscatorConflicts() error {
	if i.ObfuscatorKey != "" && i.usesAwgObfuscation() {
		return &ParseError{l18n.Sprintf("ObfuscatorKey cannot be combined with AmneziaWG obfuscation (Jc, S1-S4, H1-H4, I1-I5)"), i.ObfuscatorKey}
	}
	return nil
}

// Keys of a wg-obfuscator config section (wg-obfuscator.conf).
var obfuscatorSectionKeys = map[string]bool{
	"source-if": true, "source": true, "source-lport": true, "target-if": true,
	"target": true, "target-lport": true, "key": true, "masking": true,
	"static-bindings": true, "max-clients": true, "idle-timeout": true,
	"in-timeout": true, "max-dummy": true, "fwmark": true, "allow-clean": true,
	"verbose": true, "log-file": true, "log-timestamps": true, "resolve-interval": true,
}

type rawSection struct {
	header string // trimmed "[...]" line
	start  int    // index of the header line
	end    int    // index after the last line
	kv     map[string]string
}

func stripComment(line string) string {
	if pound := strings.IndexByte(line, '#'); pound >= 0 {
		line = line[:pound]
	}
	return strings.TrimSpace(line)
}

// splitSections returns the sections of a config text; lines before the
// first header are not part of any section.
func splitSections(lines []string) []*rawSection {
	var out []*rawSection
	var cur *rawSection
	for i, raw := range lines {
		line := stripComment(raw)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && len(line) > 2 {
			if cur != nil {
				cur.end = i
			}
			cur = &rawSection{header: line, start: i, kv: map[string]string{}}
			out = append(out, cur)
			continue
		}
		if cur == nil || line == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			cur.kv[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		} else {
			cur.kv[""] = line // marks a malformed line
		}
	}
	if cur != nil {
		cur.end = len(lines)
	}
	return out
}

func isWgSection(header string) bool {
	h := strings.ToLower(header)
	return h == "[interface]" || h == "[peer]"
}

// obfuscatorSettings returns the settings of a wg-obfuscator section, or nil
// if it has unknown keys or lacks target and key.
func obfuscatorSettings(s *rawSection) map[string]string {
	for k := range s.kv {
		if !obfuscatorSectionKeys[k] {
			return nil
		}
	}
	if s.kv["target"] == "" || s.kv["key"] == "" {
		return nil
	}
	return s.kv
}

// isLoopbackEndpoint matches "Endpoint = 127.0.0.1:port" (or localhost);
// an empty port matches any port.
func isLoopbackEndpoint(line, port string) bool {
	k, v, ok := strings.Cut(stripComment(line), "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(k), "endpoint") {
		return false
	}
	v = strings.TrimSpace(v)
	colon := strings.LastIndexByte(v, ':')
	if colon < 0 {
		return false
	}
	host := v[:colon]
	if host != "127.0.0.1" && !strings.EqualFold(host, "localhost") {
		return false
	}
	return port == "" || v[colon+1:] == strings.TrimSpace(port)
}

// foldObfuscatorSections folds a wg-obfuscator client config pasted into the
// same file (as WireGuard Obfuscator Easy gives it: a [main] section) into
// the tunnel. Its key, masking and max-dummy become the Obfuscator* keys of
// [Interface], and a peer endpoint pointing at the local obfuscator
// (127.0.0.1:source-lport) is replaced by the obfuscator server ("target").
// Text without such sections is returned unchanged.
func foldObfuscatorSections(s string) (string, error) {
	lines := strings.Split(s, "\n")
	sections := splitSections(lines)
	var obfs []map[string]string
	drop := map[int]bool{}
	for _, sec := range sections {
		if isWgSection(sec.header) {
			continue
		}
		m := obfuscatorSettings(sec)
		if m == nil {
			return "", &ParseError{l18n.Sprintf("Unknown config section"), sec.header}
		}
		obfs = append(obfs, m)
		for i := sec.start; i < sec.end; i++ {
			drop[i] = true
		}
	}
	if len(obfs) == 0 {
		return s, nil
	}

	// Prefer the section whose local port a peer actually points at.
	chosen := obfs[0]
	for _, m := range obfs {
		port := m["source-lport"]
		if port == "" {
			continue
		}
		for _, sec := range sections {
			if !strings.EqualFold(sec.header, "[peer]") {
				continue
			}
			for i := sec.start; i < sec.end; i++ {
				if isLoopbackEndpoint(lines[i], port) {
					chosen = m
				}
			}
		}
	}

	var ifaceHeader = -1
	hasKey := false
	for _, sec := range sections {
		if strings.EqualFold(sec.header, "[interface]") {
			if ifaceHeader < 0 {
				ifaceHeader = sec.start
			}
			if _, ok := sec.kv["obfuscatorkey"]; ok {
				hasKey = true
			}
		}
	}

	var out []string
	for i, line := range lines {
		if drop[i] {
			continue
		}
		if isLoopbackEndpoint(line, chosen["source-lport"]) {
			line = "Endpoint = " + chosen["target"]
		}
		out = append(out, line)
		if i == ifaceHeader && !hasKey {
			out = append(out, "ObfuscatorKey = "+chosen["key"])
			if v := chosen["masking"]; v != "" {
				out = append(out, "ObfuscatorMasking = "+v)
			}
			if v := chosen["max-dummy"]; v != "" {
				out = append(out, "ObfuscatorMaxDummy = "+v)
			}
		}
	}
	return strings.Join(out, "\n"), nil
}
