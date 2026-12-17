package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
)

// fatalWait keeps the console open on double-click launches so errors
// can actually be read before the process exits.
func fatalWait(format string, args ...any) {
	log.Printf(format, args...)
	waitExit()
	os.Exit(1)
}

func waitExit() {
	fmt.Println("\n[collector] press Enter to close")
	fmt.Scanln()
}

// defaultRouteIP parses `route print -4` for the 0.0.0.0/0 route and returns
// the interface IP bound to it — i.e. the adapter that reaches the internet.
func defaultRouteIP() string {
	out, err := exec.Command("route", "print", "-4").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) >= 5 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" {
			if net.ParseIP(f[3]) != nil {
				return f[3] // interface IP column
			}
		}
	}
	return ""
}

// pickInterface resolves which adapter to capture: explicit IFACE override,
// else the default-route adapter, else the first active IPv4 interface.
func pickInterface(want string) (string, *net.Interface, error) {
	if want == "" {
		if dip := defaultRouteIP(); dip != "" {
			want = dip
			log.Printf("[collector] auto-selected default-route interface IP: %s", dip)
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", nil, err
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ip4 := ipn.IP.To4()
				if ip4 == nil {
					continue
				}
				if want == "" || want == ifc.Name || want == ip4.String() {
					return ip4.String(), &ifc, nil
				}
			}
		}
	}
	return "", nil, &simpleErr{"no active IPv4 interface found — set IFACE=<name or ip>"}
}

type simpleErr struct{ s string }

func (e *simpleErr) Error() string { return e.s }
