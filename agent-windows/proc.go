package main

// proc.go — real process attribution for outbound flows.
//
// Once per export window we snapshot the OS socket tables
// (GetExtendedTcpTable / GetExtendedUdpTable, iphlpapi) to map
// local-port → owning PID, and lazily rebuild a PID → exe-name cache via
// Toolhelp32. Outbound only: inbound remotes have no process on this host.

import (
	"encoding/binary"
	"log"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afInet         = 2
	tcpOwnerPIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpOwnerPID    = 1 // UDP_TABLE_OWNER_PID
	namesMaxAge    = 30 * time.Second
	namesMinRetry  = 2 * time.Second
	tableMaxAge    = 900 * time.Millisecond // one export window
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	procExtTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procExtUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

type procTable struct {
	mu       sync.Mutex
	names    map[uint32]string // pid -> exe name (full snapshot ~every 30s)
	namesAt  time.Time
	tcpPorts map[uint16]uint32 // local port -> pid
	udpPorts map[uint16]uint32
	at       time.Time
}

var procs = &procTable{
	names:    map[uint32]string{},
	tcpPorts: map[uint16]uint32{},
	udpPorts: map[uint16]uint32{},
}

// refresh rebuilds the port→pid tables (ms-level) and refreshes process
// names only when they go stale. Called once per export window with flows.
// The recover keeps a syscall hiccup from killing the export goroutine.
func (p *procTable) refresh() {
	p.mu.Lock()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[procs] refresh: %v", r)
		}
		p.mu.Unlock()
	}()
	now := time.Now()
	if now.Sub(p.at) < tableMaxAge {
		return
	}
	p.at = now
	p.tcpPorts = getTcpPorts()
	p.udpPorts = getUdpPorts()
	if len(p.tcpPorts)+len(p.udpPorts) == 0 {
		return
	}
	if now.Sub(p.namesAt) > namesMaxAge {
		p.loadNames()
	}
}

// name attributes one outbound flow (by its local port + protocol) to the
// owning process, e.g. "chrome.exe". Rate-limited name refresh on misses.
func (p *procTable) name(localP uint16, proto uint8) (out string) {
	p.mu.Lock()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[procs] name: %v", r)
		}
		p.mu.Unlock()
	}()
	if time.Since(p.at) > tableMaxAge {
		// export loop skipped windows (idle) — tables went stale
		p.at = time.Now()
		p.tcpPorts = getTcpPorts()
		p.udpPorts = getUdpPorts()
		if time.Since(p.namesAt) > namesMaxAge {
			p.loadNames()
		}
	}
	var pid uint32
	var ok bool
	if proto == 17 {
		pid, ok = p.udpPorts[localP]
	} else {
		pid, ok = p.tcpPorts[localP]
	}
	if !ok || pid == 0 {
		return ""
	}
	if n := p.names[pid]; n != "" {
		return n
	}
	if time.Since(p.namesAt) > namesMinRetry {
		p.loadNames() // new process spawned since the last snapshot
	}
	return p.names[pid]
}

// loadNames replaces the pid→name map with a full Toolhelp32 snapshot.
// Caller holds p.mu.
func (p *procTable) loadNames() {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)
	fresh := map[uint32]string{}
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return
	}
	for {
		fresh[pe.ProcessID] = windows.UTF16ToString(pe.ExeFile[:])
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	p.names = fresh
	p.namesAt = time.Now()
}

// getTcpPorts returns local-port → pid for every TCP endpoint.
// MIB_TCPROW_OWNER_PID: state(4) localAddr(4) localPort(4) remoteAddr(4)
// remotePort(4) pid(4) = 24 bytes; ports are big-endian in the low word.
func getTcpPorts() map[uint16]uint32 {
	buf, ok := extTable(procExtTcpTable, tcpOwnerPIDAll)
	if !ok {
		return map[uint16]uint32{}
	}
	n := int(binary.LittleEndian.Uint32(buf[0:4]))
	out := make(map[uint16]uint32, n)
	for i := 0; i < n; i++ {
		base := 4 + i*24
		if base+24 > len(buf) {
			break
		}
		port := binary.BigEndian.Uint16(buf[base+8 : base+10])
		pid := binary.LittleEndian.Uint32(buf[base+20 : base+24])
		if pid != 0 {
			out[port] = pid
		}
	}
	return out
}

// getUdpPorts returns local-port → pid for every UDP endpoint.
// MIB_UDPROW_OWNER_PID: localAddr(4) localPort(4) pid(4) = 12 bytes.
func getUdpPorts() map[uint16]uint32 {
	buf, ok := extTable(procExtUdpTable, udpOwnerPID)
	if !ok {
		return map[uint16]uint32{}
	}
	n := int(binary.LittleEndian.Uint32(buf[0:4]))
	out := make(map[uint16]uint32, n)
	for i := 0; i < n; i++ {
		base := 4 + i*12
		if base+12 > len(buf) {
			break
		}
		port := binary.BigEndian.Uint16(buf[base+4 : base+6])
		pid := binary.LittleEndian.Uint32(buf[base+8 : base+12])
		if pid != 0 {
			out[port] = pid
		}
	}
	return out
}

// extTable calls one GetExtended*Table function with the standard
// two-call sizing dance and returns the raw table buffer.
// Convention: the sizing call (NULL buffer) returns ERROR_INSUFFICIENT_BUFFER
// (122) — that is the EXPECTED result — and the real call returns NO_ERROR (0).
func extTable(proc *windows.LazyProc, tableClass uint32) ([]byte, bool) {
	var size uint32
	ret, _, _ := proc.Call(
		uintptr(0), // NULL: size query only
		uintptr(unsafe.Pointer(&size)),
		uintptr(0),
		afInet,
		uintptr(tableClass),
		uintptr(0),
	)
	const errInsufficientBuffer = 122
	if ret != errInsufficientBuffer || size == 0 || size > 64<<20 {
		return nil, false
	}
	buf := make([]byte, size)
	ret, _, _ = proc.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		uintptr(0),
		afInet,
		uintptr(tableClass),
		uintptr(0),
	)
	if ret != 0 {
		return nil, false
	}
	if int64(size) > int64(len(buf)) {
		// table grew between the sizing call and this one — the buffer is
		// truncated mid-row; bail and let the next window retry with a
		// fresh size (slicing past len would panic)
		return nil, false
	}
	return buf, true
}
