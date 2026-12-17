# patcher: R15 daily email report in ingestion
import io

f = "alerter.go"
src = io.open(f, encoding="utf-8").read()

# 1. report loop method (after alertMessage func)
anchor = "func alertMessage(t Threat) string {"
report = """// reportLoop sends a daily 24h summary email when SMTP is configured.
func (a *alerter) reportLoop(pool interface{ QueryRow(ctx context.Context, sql string, args ...any) pgxRow }) {
	if a.cfg.SMTPHost == "" || a.cfg.EmailTo == "" {
		return
	}
	for {
		time.Sleep(24 * time.Hour)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var flows, attacks int64
		var topCountry string
		err := pool.QueryRow(ctx,
			`SELECT count(*),
			        count(*) FILTER (WHERE flow_type IN ('attack','susp')),
			        COALESCE((SELECT src_country FROM flows
			                  WHERE ts > now() - INTERVAL '24 hours' AND src_country <> 'XX'
			                  GROUP BY src_country ORDER BY count(*) DESC LIMIT 1), 'n/a')
			 FROM flows WHERE ts > now() - INTERVAL '24 hours'`,
		).Scan(&flows, &attacks, &topCountry)
		cancel()
		if err != nil {
			continue
		}
		subject := fmt.Sprintf("[Who is comming] Daily report - %d flows, %d threats", flows, attacks)
		body := fmt.Sprintf(
			"Last 24 hours on your network:\\n"+
				"- total flows: %d\\n"+
				"- suspicious/attack events: %d\\n"+
				"- noisiest source country: %s\\n\\n"+
				"Full history: your Who is comming dashboard (Reports tab).",
			flows, attacks, topCountry)
		a.sendEmailRaw(subject, body)
		log.Printf("[alert/report] daily summary emailed")
	}
}

// sendEmailRaw sends a plain-text email via the configured SMTP server.
func (a *alerter) sendEmailRaw(subject, body string) {
	addr := fmt.Sprintf("%s:%d", a.cfg.SMTPHost, a.cfg.SMTPPort)
	if a.cfg.SMTPPort == 0 {
		addr = a.cfg.SMTPHost + ":587"
	}
	from := a.cfg.EmailFrom
	if from == "" {
		from = "netscope@localhost"
	}
	headers := fmt.Sprintf(
		"From: %s\\r\\nTo: %s\\r\\nSubject: %s\\r\\nMIME-Version: 1.0\\r\\nContent-Type: text/plain; charset=utf-8\\r\\n\\r\\n%s",
		from, a.cfg.EmailTo, subject, body)

	var auth smtp.Auth
	if a.cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", a.cfg.SMTPUser, a.cfg.SMTPPass, a.cfg.SMTPHost)
	}
	if err := smtp.SendMail(addr, auth, from, []string{a.cfg.EmailTo}, []byte(headers)); err != nil {
		log.Printf("[alert/email] %v", err)
	}
}

func alertMessage(t Threat) string {"""

if anchor not in src:
    raise SystemExit("alertMessage anchor not found")
src = src.replace(anchor, report, 1)

# 2. imports: context + pgx iface not needed if we take *pgxpool.Pool directly — simpler: accept *pgxpool.Pool
src = src.replace('import (\n\t"bytes"\n\t"encoding/json"\n\t"fmt"\n\t"log"\n\t"net/http"\n\t"net/smtp"\n\t"net/url"\n\t"os"\n\t"strconv"\n\t"strings"\n\t"time"\n)',
                  'import (\n\t"bytes"\n\t"context"\n\t"encoding/json"\n\t"fmt"\n\t"log"\n\t"net/http"\n\t"net/smtp"\n\t"net/url"\n\t"os"\n\t"strconv"\n\t"strings"\n\t"time"\n\n\t"github.com/jackc/pgx/v5/pgxpool"\n)', 1)

io.open(f, "w", encoding="utf-8", newline="").write(src)
print("alerter.go: reportLoop + sendEmailRaw added")
