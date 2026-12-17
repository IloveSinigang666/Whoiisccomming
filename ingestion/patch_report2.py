# fix reportLoop: use *pgxpool.Pool properly
import io

f = "alerter.go"
src = io.open(f, encoding="utf-8").read()

old = "func (a *alerter) reportLoop(pool interface{ QueryRow(ctx context.Context, sql string, args ...any) pgxRow }) {"
new = "func (a *alerter) reportLoop(pool *pgxpool.Pool) {"
assert old in src, "reportLoop signature anchor"
src = src.replace(old, new, 1)

# remove bogus pgxRow reference (pgx QueryRow returns pgx.Row — assign to _)
old = "\t\tvar flows, attacks int64\n\t\tvar topCountry string\n\t\terr := pool.QueryRow(ctx,"
new = "\t\tvar flows, attacks int64\n\t\tvar topCountry string\n\t\terr := pool.QueryRow(ctx,"
if old not in src:
    raise SystemExit("queryrow anchor missing")
# fix scan: pgx Row.Scan works the same; remove the undefined pgxRow type by ensuring import used
old_imp = '\t"github.com/jackc/pgx/v5/pgxpool"\n'
# already imported? check
if 'pgxpool' not in src.split('import (')[1].split(')')[0]:
    raise SystemExit("pgxpool import missing")

io.open(f, "w", encoding="utf-8", newline="").write(src)
print("reportLoop fixed")
