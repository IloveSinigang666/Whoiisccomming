package main

// dns_sni.go — real DNS/SNI sniffing so flows can show WHICH domain a remote
// IP belongs to. Two sources, both read straight from packets already
// captured by captureLoop (no extra sockets, no interception):
//
//   - DNS responses (UDP/TCP port 53): every A-record answer maps IP → name
//   - TLS ClientHello (outbound 443): the SNI extension maps dst IP → hostname
//
// Cache is per remote IP, newest-first, max 8 names, 15 min TTL.

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	domainTTL  = 15 * time.Minute
	domainCap  = 8  // remembered names per remote IP
	domainSweep = 4096 // sweep the whole cache above this many IPs
)

type domEntry struct {
	name    string
	expires time.Time
}

type domainCache struct {
	mu sync.Mutex
	m  map[string][]domEntry // remote IP -> names, newest first
}

func (d *domainCache) put(ip, name string) {
	if ip == "" || !validName(name) {
		return
	}
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[string][]domEntry{}
	}
	if len(d.m) > domainSweep {
		d.sweep(now)
	}
	names := d.m[ip]
	// dedupe: drop any existing copy of this name
	kept := names[:0:0]
	for _, e := range names {
		if e.name != name && e.expires.After(now) {
			kept = append(kept, e)
		}
	}
	names = append(kept, domEntry{name: name, expires: now.Add(domainTTL)})
	if len(names) > domainCap {
		names = names[:domainCap]
	}
	d.m[ip] = names
}

// get returns the freshest known domain for a remote IP ("").
func (d *domainCache) get(ip string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, e := range d.m[ip] {
		if e.expires.After(time.Now()) {
			return e.name
		}
	}
	return ""
}

func (d *domainCache) sweep(now time.Time) {
	for ip, names := range d.m {
		kept := names[:0]
		for _, e := range names {
			if e.expires.After(now) {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(d.m, ip)
		} else {
			d.m[ip] = kept
		}
	}
}

// validName keeps obviously-bogus captures out of the cache (reverse-lookup
// zones, control bytes, oversized labels).
func validName(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	low := strings.ToLower(name)
	if strings.HasSuffix(low, ".in-addr.arpa") || strings.HasSuffix(low, ".ip6.arpa") {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_' || r == '*':
		default:
			return false
		}
	}
	return true
}

// ---- packet payload sniffing (called from parseIPv4) ----

// sniffPayload inspects one packet's app-layer payload. Cheap guards first:
// this runs per packet, so anything that isn't DNS/TLS-ClientHello is two
// comparisons and done.
func sniffPayload(pl []byte, proto uint8, src, dst, hostIP string, sport, dport uint16, col *collector) {
	switch {
	case proto == 17 && (dport == 53 || sport == 53):
		parseDNS(pl, col)
	case proto == 6 && (dport == 53 || sport == 53) && len(pl) > 2:
		parseDNS(pl[2:], col) // TCP DNS frames are 2-byte-length prefixed
	case proto == 6 && dport == 443 && src == hostIP:
		parseSNI(pl, dst, col) // ClientHello leaves OUR host for dst
	}
}

// parseDNS extracts the question name and maps every A-record answer to it.
// Queries (QR=0) carry no addresses, so they bail immediately.
func parseDNS(pl []byte, col *collector) {
	if len(pl) < 12 {
		return
	}
	flags := binary.BigEndian.Uint16(pl[2:4])
	if flags&0x8000 == 0 {
		return // query, not response
	}
	qd := int(binary.BigEndian.Uint16(pl[4:6]))
	an := int(binary.BigEndian.Uint16(pl[6:8]))
	if an == 0 {
		return
	}
	off := 12
	qname := ""
	if qd >= 1 {
		n, end, ok := dnsName(pl, off)
		if !ok || end+4 > len(pl) {
			return
		}
		qname = n
		off = end + 4 // skip qtype + qclass
	}
	for i := 0; i < an && off < len(pl); i++ {
		_, nend, ok := dnsName(pl, off) // answer owner name (usually a pointer)
		if !ok {
			return
		}
		off = nend
		if off+10 > len(pl) {
			return
		}
		rtype := binary.BigEndian.Uint16(pl[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(pl[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pl) {
			return
		}
		if rtype == 1 && rdlen == 4 { // A record
			col.dom.put(net.IP(pl[off : off+4]).String(), qname)
		}
		off += rdlen
	}
}

// dnsName decodes a (possibly compressed) DNS name starting at off.
// Returns the name and the offset just past it in the ORIGINAL position.
func dnsName(b []byte, off int) (string, int, bool) {
	var sb []byte
	jumped := false
	end := -1
	hops := 0
	for {
		if off < 0 || off >= len(b) {
			return "", end, false
		}
		l := int(b[off])
		switch {
		case l == 0: // root label
			off++
			if !jumped {
				end = off
			}
			if len(sb) == 0 {
				return "", end, false
			}
			return string(sb), end, true
		case l&0xC0 == 0xC0: // compression pointer
			if off+1 >= len(b) {
				return "", end, false
			}
			ptr := (int(l&0x3F) << 8) | int(b[off+1])
			if !jumped {
				end = off + 2
			}
			off = ptr
			jumped = true
			hops++
			if hops > 32 || off >= len(b) {
				return "", end, false
			}
		case l&0xC0 != 0: // reserved label types — not valid here
			return "", end, false
		default:
			if off+1+l > len(b) || len(sb)+1+l > 253 {
				return "", end, false
			}
			if len(sb) > 0 {
				sb = append(sb, '.')
			}
			sb = append(sb, b[off+1:off+1+l]...)
			off += 1 + l
		}
	}
}

// parseSNI pulls the hostname out of a TLS ClientHello (outbound 443).
// Best-effort on the first record; fragmented hellos simply miss (rare).
func parseSNI(pl []byte, dst string, col *collector) {
	if len(pl) < 6 || pl[0] != 0x16 { // TLS handshake record
		return
	}
	recLen := int(binary.BigEndian.Uint16(pl[3:5]))
	if recLen < 4 || recLen > len(pl)-5 {
		return
	}
	hs := pl[5 : 5+recLen]
	if hs[0] != 0x01 { // not ClientHello
		return
	}
	off := 4              // past handshake type + len24
	off += 2 + 32         // client version + random
	if off >= len(hs) {
		return
	}
	sid := int(hs[off]) // session id
	off += 1 + sid
	if off+2 > len(hs) {
		return
	}
	cs := int(binary.BigEndian.Uint16(hs[off : off+2])) // cipher suites
	off += 2 + cs
	if off >= len(hs) {
		return
	}
	comp := int(hs[off]) // compression methods
	off += 1 + comp
	if off+2 > len(hs) {
		return
	}
	extTotal := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	end := off + extTotal
	if end > len(hs) {
		end = len(hs)
	}
	for off+4 <= end {
		et := binary.BigEndian.Uint16(hs[off : off+2])
		el := int(binary.BigEndian.Uint16(hs[off+2 : off+4]))
		off += 4
		if el > end-off {
			return // malformed
		}
		if et == 0 && el >= 5 { // server_name extension
			nl := int(binary.BigEndian.Uint16(hs[off+3 : off+5]))
			if nl > 0 && off+5+nl <= end {
				col.dom.put(dst, string(hs[off+5:off+5+nl]))
			}
			return
		}
		off += el
	}
}
