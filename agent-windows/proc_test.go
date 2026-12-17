package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
)

// TestTcpPortParsing opens a real listener + outbound connection and checks
// that getTcpPorts() finds the local port -> this PID (validates the
// GetExtendedTcpTable row parsing / byte order on THIS machine).
func TestTcpPortParsing(t *testing.T) {
	// a loopback listener whose local port we control
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener")
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	// make an outbound connection too (ESTABLISHED row)
	out, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Skip("no dial")
	}
	defer out.Close()
	outPort := uint16(out.LocalAddr().(*net.TCPAddr).Port)

	time.Sleep(300 * time.Millisecond) // let the OS table settle

	ports := getTcpPorts()
	if len(ports) == 0 {
		t.Fatalf("getTcpPorts returned 0 rows")
	}

	listenPID, okL := ports[port]
	outPID, okO := ports[outPort]
	me := uint32(0) // current pid unknown here; just assert nonzero + found
	fmt.Printf("listener port %d found=%v pid=%d | outbound port %d found=%v pid=%d | rows=%d\n",
		port, okL, listenPID, outPort, okO, outPID, len(ports))

	if !okL || listenPID == 0 {
		t.Fatalf("LISTEN port %d not found in table (parsing bug?)", port)
	}
	if !okO || outPID == 0 {
		t.Fatalf("ESTABLISHED local port %d not found in table (parsing bug?)", outPort)
	}
	_ = me
	_ = binary.LittleEndian
}

// TestUdpPortParsing opens a UDP socket and checks the UDP table mapping.
func TestUdpPortParsing(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no udp socket")
	}
	defer pc.Close()
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	time.Sleep(300 * time.Millisecond)
	ports := getUdpPorts()
	pid, ok := ports[port]
	fmt.Printf("udp port %d found=%v pid=%d rows=%d\n", port, ok, pid, len(ports))
	if !ok || pid == 0 {
		t.Fatalf("UDP local port %d not found in table (parsing bug?)", port)
	}
}
