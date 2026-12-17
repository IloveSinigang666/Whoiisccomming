import io, os

base = "C:/Users/Tristan/Desktop/Project/Who is comming"

# 1. socket.ts: remove mock functions
f = base + "/dashboard/src/lib/socket.ts"
s = io.open(f, encoding="utf-8").read()
i1 = s.find("/** Mock generators")
i2 = s.find("// local copy to avoid circular import")
if i1 >= 0 and i2 > i1:
    s = s[:i1] + s[i2:]
io.open(f, "w", encoding="utf-8", newline="").write(s)
print("1. socket.ts mock removed")

# 2. App.tsx: remove mock/demo
f = base + "/dashboard/src/App.tsx"
s = io.open(f, encoding="utf-8").read()
s = s.replace("import { connect, disconnect, startMock, stopMock } from './lib/socket'", "import { connect, disconnect } from './lib/socket'")
s = s.replace("    let mockOn = false\n", "")
s = s.replace("    const offDemo = bus.on<{ on: boolean }>('demo', ({ on }) => setDemo(on))\n", "")
s = s.replace("      if (connected && mockOn) { stopMock(); mockOn = false }\n", "")
s = s.replace("      if (!connected && !mockOn) { startMock(); mockOn = true }\n", "")
s = s.replace("    const t = setTimeout(() => {\n      if (!mockOn) { startMock(); mockOn = true }\n    }, 1500)\n", "")
s = s.replace("clearTimeout(t); stopMock(); disconnect()", "disconnect()")
s = s.replace("  const [demo, setDemo] = useState(false)\n", "")
s = s.replace(' {demo && <span className="demo-chip">DEMO DATA</span>}', "")
s = s.replace(" demo={demo}", "")
io.open(f, "w", encoding="utf-8", newline="").write(s)
print("2. App.tsx cleaned")

# 3. TopBar: remove demo
f = base + "/dashboard/src/components/TopBar.tsx"
s = io.open(f, encoding="utf-8").read()
s = s.replace("  demo: boolean\n", "")
s = s.replace("  demo,\n", "")
s = s.replace('      {demo && <span className="demo-chip">DEMO DATA</span>}\n', "")
io.open(f, "w", encoding="utf-8", newline="").write(s)
print("3. TopBar cleaned")

# 4. SettingsView: remove demo text
f = base + "/dashboard/src/components/SettingsView.tsx"
s = io.open(f, encoding="utf-8").read()
i1 = s.find("Demo arcs always show on Global")
if i1 >= 0:
    i2 = s.find("</p>", i1)
    if i2 > i1:
        s = s[:i1] + s[i2+4:]
io.open(f, "w", encoding="utf-8", newline="").write(s)
print("4. SettingsView cleaned")

# 5. StatsRow: remove getPrefs import
f = base + "/dashboard/src/components/StatsRow.tsx"
s = io.open(f, encoding="utf-8").read()
s = s.replace("import { getPrefs } from '../lib/settings'\n", "")
io.open(f, "w", encoding="utf-8", newline="").write(s)
print("5. StatsRow cleaned")

# 6. api main.py: remove sim
f = base + "/api/app/main.py"
s = io.open(f, encoding="utf-8").read()
s = s.replace("from . import sim\n", "")
s = s.replace("    elif SIM:\n        task = asyncio.create_task(sim.run())\n", "")
s = s.replace('"mode": "redis" if REDIS_ADDR else ("sim" if SIM else "static")', '"mode": "redis" if REDIS_ADDR else "real"')
s = s.replace('SIM = os.environ.get("SIM", "1") == "1"\n', "")
io.open(f, "w", encoding="utf-8", newline="").write(s)
print("6. api main.py cleaned")

# 7. remove sim.py
sim_f = base + "/api/app/sim.py"
if os.path.exists(sim_f):
    os.remove(sim_f)
    print("7. sim.py removed")

# 8. ingestion main.go: remove sim
f = base + "/ingestion/main.go"
s = io.open(f, encoding="utf-8").read()
s = s.replace("\tif cfg.SIM {\n\t\tgo col.runSim()\n\t}\n", "")
s = s.replace('log.Printf("[ingestion] listening on %s (sim=%v)", cfg.Listen, cfg.SIM)', 'log.Printf("[ingestion] listening on %s", cfg.Listen)')
io.open(f, "w", encoding="utf-8", newline="").write(s)
print("8. ingestion main.go cleaned")

# 9. collector.go: remove runSim + sim helpers
f = base + "/ingestion/collector.go"
s = io.open(f, encoding="utf-8").read()
i1 = s.find("// ---- built-in simulator")
i2 = s.find("func ipify(")
if i1 >= 0 and i2 > i1:
    s = s[:i1] + s[i2:]
io.open(f, "w", encoding="utf-8", newline="").write(s)
print("9. collector.go cleaned")

# 10. compose: remove SIM env vars
f = base + "/docker-compose.yml"
s = io.open(f, encoding="utf-8").read()
s = s.replace("      - SIM=0                      # real pipeline: agent -> ingestion -> redis -> api\n", "")
io.open(f, "w", encoding="utf-8", newline="").write(s)
print("10. compose cleaned")

print("\n=== ALL SIM/DEMO/FAKE DATA REMOVED ===")
