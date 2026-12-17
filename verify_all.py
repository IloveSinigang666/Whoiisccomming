import os, io

base = "C:/Users/Tristan/Desktop/Project/Who is comming"
results = []

def check(label, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    results.append(f"{'PASS' if condition else 'FAIL'}  {label}  {detail}")

# 1. Map zoom limits + panning (worldCopyJump = approved wrap-around panning,
#    replaces the old maxBounds clamp which fought the wrap behaviour)
mc = io.open(base + "/dashboard/src/components/MapCanvas.tsx", encoding="utf-8").read()
check("minZoom: 2", "minZoom: 2" in mc)
check("maxZoom: 12", "maxZoom: 12" in mc)
check("worldCopyJump", "worldCopyJump: true" in mc)
check("canvas arc engine", "arc-canvas" in mc and "quadraticCurveTo" in mc)

# 2. No arrowheads/chevrons/trail/glow
check("no marker-end", "marker-end" not in mc)
check("no ensureArrowDefs", "ensureArrowDefs" not in mc)
check("no chevrons", "flow-chev" not in mc and "textPath" not in mc)
check("no trail", "flow-trail" not in mc)

# 3. canvas arc engine (SVG arc-life machinery was replaced by the 2D canvas)
css = io.open(base + "/dashboard/src/styles.css", encoding="utf-8").read()
check("no dead SVG arc css", "arc-life" not in css and "flow-dot" not in css)
check("no glow drop-shadow on arcs", "drop-shadow(0 0 3px" not in css and "drop-shadow(0 0 8px" not in css)

# 4. arc cap 60
check("arc cap 60", "> 60" in mc)

# 5. no sim/mock in dashboard src
for root, dirs, files in os.walk(base + "/dashboard/src"):
    for f in files:
        if f.endswith(('.ts', '.tsx')):
            content = io.open(os.path.join(root, f), encoding="utf-8").read()
            check(f"no mock in {f}", "startMock" not in content and "stopMock" not in content)

# 6. no sim.py
check("no sim.py", not os.path.exists(base + "/api/app/sim.py"))

# 7. no honeypot
check("no honeypot", not os.path.exists(base + "/honeypot"))

# 8. WAN IP with lat/lon
misc = io.open(base + "/api/app/routers/misc.py", encoding="utf-8").read()
check("wan lat/lon", "lat" in misc and "lon" in misc and "ip-api" in misc)
check("wan refresh 60s", "sleep(60" in misc)

# 9. homePos tracking
check("homePos ref", "homePos" in mc)
check("arcs use homePos", "homePos.current" in mc)

# 10. IP Detail Drawer
check("IpDetailDrawer", os.path.exists(base + "/dashboard/src/components/IpDetailDrawer.tsx"))

# 11. Keyboard shortcuts
check("useKeyboardShortcuts", os.path.exists(base + "/dashboard/src/hooks/useKeyboardShortcuts.ts"))

# 12. Watchlist
check("WatchlistView", os.path.exists(base + "/dashboard/src/components/WatchlistView.tsx"))
check("watchlist.ts", os.path.exists(base + "/dashboard/src/lib/watchlist.ts"))

# 13. Rate sparkline (inline in the Sidebar card; standalone component removed)
sb = io.open(base + "/dashboard/src/components/Sidebar.tsx", encoding="utf-8").read()
check("rate sparkline (Sidebar)", "sparkline history" in sb and "<svg" in sb)

# 14. Saved view
check("savedview.ts", os.path.exists(base + "/dashboard/src/lib/savedview.ts"))

# 15. Metrics endpoint
main_py = io.open(base + "/api/app/main.py", encoding="utf-8").read()
check("/metrics route", '"/metrics"' in main_py)

# 16. Daily report
al = io.open(base + "/ingestion/alerter.go", encoding="utf-8").read()
check("reportLoop", "reportLoop" in al)
check("sendEmailRaw", "sendEmailRaw" in al)

# 17. Quarantine in eBPF C
c = io.open(base + "/agent/bpf/flowtrack.bpf.c", encoding="utf-8").read()
check("cfg_quarantine map", "cfg_quarantine" in c)
check("quarantine XDP_DROP", "XDP_DROP" in c)

# 18. Clipboard + intel_links
check("clipboard.ts", os.path.exists(base + "/dashboard/src/lib/clipboard.ts"))
check("intel_links.ts", os.path.exists(base + "/dashboard/src/lib/intel_links.ts"))

# 19. Overview + Servers views
check("OverviewView", os.path.exists(base + "/dashboard/src/components/OverviewView.tsx"))
check("ServersView", os.path.exists(base + "/dashboard/src/components/ServersView.tsx"))

# 20. Connection indicator
tb = io.open(base + "/dashboard/src/components/TopBar.tsx", encoding="utf-8").read()
check("connection indicator", "connected" in tb and "#10b981" in tb)

# 21. CopyIp + IntelLinks components
check("ipactions.tsx", os.path.exists(base + "/dashboard/src/components/ipactions.tsx"))

# 22. center-overlay uses the unified sidebar glass (rgba(9,9,11,0.25)+blur14)
check("center-overlay unified glass", "rgba(9, 9, 11, 0.25)" in css and "blur(14px)" in css)

# 23. beaconing detection
det = io.open(base + "/ingestion/detector.go", encoding="utf-8").read()
check("beaconing", "checkBeacon" in det and "beaconKey" in det)

# 24. proto field
check("proto in ingestion Flow", "Proto" in io.open(base + "/ingestion/collector.go", encoding="utf-8").read())

# 25. no includeSim anywhere in dashboard
found_sim = False
for root, dirs, files in os.walk(base + "/dashboard/src"):
    for f in files:
        if f.endswith(('.ts', '.tsx')):
            content = io.open(os.path.join(root, f), encoding="utf-8").read()
            if "includeSim" in content:
                found_sim = True
                results.append(f"FAIL  includeSim still in {f}")
check("no includeSim", not found_sim)

# ---- 26. geo accuracy upgrade (Phases A–D + P3) ----
geo_ts = io.open(base + "/dashboard/src/lib/geo.ts", encoding="utf-8").read()
check("anycast resolver set", "ANYCAST_RESOLVERS" in geo_ts and "'1.1.1.1'" in geo_ts)
check("precise home request", "requestPreciseHome" in geo_ts and "enableHighAccuracy" in geo_ts)
check("geoApprox helper", "isGeoApprox" in geo_ts)

rtt_go = os.path.exists(base + "/agent-windows/rtt.go")
check("collector rtt.go", rtt_go)
if rtt_go:
    rtt = io.open(base + "/agent-windows/rtt.go", encoding="utf-8").read()
    check("rtt IcmpSendEcho", "IcmpSendEcho" in rtt)
    check("rtt guarded loop", 'guardLoop("rtt"' in rtt)
check("collector exports rttMs", 'f["rttMs"]' in io.open(base + "/agent-windows/capture.go", encoding="utf-8").read())

state_py = io.open(base + "/api/app/state.py", encoding="utf-8").read()
check("flow rttMs field", "rttMs" in state_py)
check("geoPlausible field", "geoPlausible" in state_py)
check("haversine physics check", "haversine_km" in state_py and "1.6" in state_py)
check("deep inspect queue store", "deepQueue" in state_py and "deepResults" in state_py)
check("rtt annotated in redis consume", "annotate_geo_plausibility" in io.open(base + "/api/app/redis_consume.py", encoding="utf-8").read())
check("wan/geo endpoint", "/wan/geo" in misc)

check("mmdb city coords", "Latitude" in io.open(base + "/ingestion/geo.go", encoding="utf-8").read())
check("geo consensus", "geoHigh" in io.open(base + "/ingestion/geo.go", encoding="utf-8").read() and "geoLow" in io.open(base + "/ingestion/geo.go", encoding="utf-8").read())
check("geofeed rfc9092", os.path.exists(base + "/ingestion/geofeed.go") and "parseGeofeedCSV" in io.open(base + "/ingestion/geofeed.go", encoding="utf-8").read())
check("rdns pop 1e100", os.path.exists(base + "/ingestion/rdns_pop.go") and "1e100.net" in io.open(base + "/ingestion/rdns_pop.go", encoding="utf-8").read())
check("city db present", os.path.exists(base + "/data/dbip-city-lite-2026-11.mmdb"))
check("compose GEO_DB city", "dbip-city-lite" in io.open(base + "/docker-compose.yml", encoding="utf-8").read())

check("probe engine", os.path.exists(base + "/agent-windows/probe.go") and "DeepProbe" in io.open(base + "/agent-windows/probe.go", encoding="utf-8").read())
check("deep-inspect endpoints", "/deep-inspect/queue" in misc and "/deep-inspect/result" in misc)
drawer = io.open(base + "/dashboard/src/components/IpDetailDrawer.tsx", encoding="utf-8").read()
check("drawer deep inspect button", "Run deep inspect" in drawer and "requestDeepInspect" in drawer)
check("map constraint circle", "deepInspect" in mc and "L.circle" in mc)
check("dashed arc rendering", "setLineDash(a.dashed" in mc and "a.dashed ? [6, 5]" in mc)
check("RTT-impossible stub (measured reach)", "f.geoPlausible === false && f.rttMs > 0" in mc and "interpolateGeo" in mc)
check("heavy 2MB/10s red bar", "mb >= 2) heavyInfo.set" in mc)

# ---- 27. data-exfil direction attribution (src = destination, actor = your host) ----
det = io.open(base + "/ingestion/detector.go", encoding="utf-8").read()
check("exfil threat dir=out", 'Dir: "out"' in det and "Data Exfil" in det)
check("alerter destination wording", 'to %s (%s)' in io.open(base + "/ingestion/alerter.go", encoding="utf-8").read())
check("api host attribution", 'dir_ == "out"' in io.open(base + "/api/app/redis_consume.py", encoding="utf-8").read())
check("threat host field", "host: str" in state_py and "dir: str" in state_py)
tv = io.open(base + "/dashboard/src/components/ThreatsView.tsx", encoding="utf-8").read()
check("exfil ui your-host arrow", "t.host || 'your host'" in tv and "destination" in tv)
check("exfil alert-only (no block)", "alert-only" in tv)
check("rightpanel exfil direction", "t.dir === 'out'" in io.open(base + "/dashboard/src/components/RightPanel.tsx", encoding="utf-8").read())

# ---- 28. DDoS detection upgrade (P1–P4) ----
cap_go = io.open(base + "/agent-windows/capture.go", encoding="utf-8").read()
check("win collector exports pkts", '"pkts"' in cap_go and "dP" in cap_go)
loader_go = io.open(base + "/agent/loader/main.go", encoding="utf-8").read()
check("loader exports pkts", 'json:"pkts,omitempty"' in loader_go and "windowDelta" in loader_go)
check("loader delta test", os.path.exists(base + "/agent/loader/main_test.go"))
col_go = io.open(base + "/ingestion/collector.go", encoding="utf-8").read()
check("Flow.Pkts", "Pkts" in col_go and 'json:"pkts,omitempty"' in col_go)
wri_go = io.open(base + "/ingestion/writer.go", encoding="utf-8").read()
check("flows pkts column", "pkts BIGINT" in wri_go and "pkts)" in wri_go)
check("api pkts parse", "pkts=int" in io.open(base + "/api/app/redis_consume.py", encoding="utf-8").read())
check("types pkts", "pkts?" in io.open(base + "/dashboard/src/lib/types.ts", encoding="utf-8").read())

flood_go = io.open(base + "/ingestion/flood.go", encoding="utf-8").read() if os.path.exists(base + "/ingestion/flood.go") else ""
check("flood engine", "DDoS Flood (distributed)" in flood_go and "DDoS Flood (single source)" in flood_go)
check("flood knobs", all(k in flood_go for k in ("FLOOD_PPS", "FLOOD_SRC_MIN", "FLOOD_PKT_MAX", "FLOOD_SHARE", "FLOOD_MIN_KBPS")))
det_go = io.open(base + "/ingestion/detector.go", encoding="utf-8").read()
check("volume lane renamed", "Inbound Volume Spike" in det_go and '"DDoS Burst"' not in det_go)
check("connection flood tcp-only", "Connection Flood" in det_go and 'f.Proto == "tcp"' in det_go)
check("flood wired in detector", "enableFlood" in det_go and "fw.observe" in det_go)
check("baseline store", os.path.exists(base + "/ingestion/baseline.go") and "ns:base:in" in io.open(base + "/ingestion/baseline.go", encoding="utf-8").read())
main_go = io.open(base + "/ingestion/main.go", encoding="utf-8").read()
check("flood wiring in main", "floodCfgFromEnv" in main_go and "setBaseline" in main_go)
check("flood tests", os.path.exists(base + "/ingestion/flood_test.go"))
if rtt_go:
    check("gateway RTT floor", "plausibleRTT" in rtt and "GetBestRoute" in rtt)
check("legend dashed note", "geo approximate" in io.open(base + "/dashboard/src/App.tsx", encoding="utf-8").read())
check("flow geoConfidence type", "geoConfidence" in io.open(base + "/dashboard/src/lib/types.ts", encoding="utf-8").read())
check("dbip attribution", "db-ip.com" in io.open(base + "/dashboard/src/components/SettingsView.tsx", encoding="utf-8").read())

# print all
passed = sum(1 for r in results if r.startswith("PASS"))
failed = sum(1 for r in results if r.startswith("FAIL"))
for r in results:
    print(r)
print(f"\n{'='*40}")
print(f"PASSED: {passed}  FAILED: {failed}")
