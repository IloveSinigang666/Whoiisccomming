package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ---- severity ranking ----

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 3
	case "high":
		return 2
	case "medium":
		return 1
	default:
		return 0
	}
}

// ---- config ----

type alertConfig struct {
	WebhookURL string
	TGToken    string
	TGChat     string
	SMTPHost   string
	SMTPPort   int
	SMTPUser   string
	SMTPPass   string
	EmailFrom  string
	EmailTo    string
	MinSev     string
}

func alertCfgFromEnv() alertConfig {
	port, _ := strconv.Atoi(os.Getenv("ALERT_SMTP_PORT"))
	return alertConfig{
		WebhookURL: os.Getenv("ALERT_WEBHOOK_URL"),
		TGToken:    os.Getenv("ALERT_TELEGRAM_TOKEN"),
		TGChat:     os.Getenv("ALERT_TELEGRAM_CHAT"),
		SMTPHost:   os.Getenv("ALERT_SMTP_HOST"),
		SMTPPort:   port,
		SMTPUser:   os.Getenv("ALERT_SMTP_USER"),
		SMTPPass:   os.Getenv("ALERT_SMTP_PASS"),
		EmailFrom:  os.Getenv("ALERT_EMAIL_FROM"),
		EmailTo:    os.Getenv("ALERT_EMAIL_TO"),
		MinSev:     envOr("ALERT_MIN_SEVERITY", "high"),
	}
}

func (c alertConfig) enabled() []string {
	var ch []string
	if c.WebhookURL != "" {
		ch = append(ch, "webhook")
	}
	if c.TGToken != "" && c.TGChat != "" {
		ch = append(ch, "telegram")
	}
	if c.SMTPHost != "" && c.EmailTo != "" {
		ch = append(ch, "email")
	}
	return ch
}

// ---- alerter ----

type alerter struct {
	cfg    alertConfig
	client *http.Client
}

func newAlerter(cfg alertConfig) *alerter {
	return &alerter{cfg: cfg, client: &http.Client{Timeout: 10 * time.Second}}
}

// reportLoop sends a daily 24h summary email when SMTP is configured.
func (a *alerter) reportLoop(pool *pgxpool.Pool) {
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
			"Last 24 hours on your network:\n"+
				"- total flows: %d\n"+
				"- suspicious/attack events: %d\n"+
				"- noisiest source country: %s\n\n"+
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
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		from, a.cfg.EmailTo, subject, body)

	var auth smtp.Auth
	if a.cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", a.cfg.SMTPUser, a.cfg.SMTPPass, a.cfg.SMTPHost)
	}
	if err := smtp.SendMail(addr, auth, from, []string{a.cfg.EmailTo}, []byte(headers)); err != nil {
		log.Printf("[alert/email] %v", err)
	}
}

func alertMessage(t Threat) string {
	if t.Dir == "out" {
		// outbound detection (Data Exfil): the remote is the DESTINATION —
		// "from" would wrongly imply it is the source
		return fmt.Sprintf("[Who is comming][%s] %s to %s (%s): %s",
			strings.ToUpper(t.Severity), t.Kind, t.Src, t.SrcCountry, t.Desc)
	}
	return fmt.Sprintf("[Who is comming][%s] %s from %s (%s): %s",
		strings.ToUpper(t.Severity), t.Kind, t.Src, t.SrcCountry, t.Desc)
}

// Dispatch fans one threat out to every configured channel (non-blocking).
func (a *alerter) Dispatch(t Threat) {
	if severityRank(t.Severity) < severityRank(a.cfg.MinSev) {
		return
	}
	msg := alertMessage(t)

	if a.cfg.WebhookURL != "" {
		go a.sendWebhook(msg)
	}
	if a.cfg.TGToken != "" && a.cfg.TGChat != "" {
		go a.sendTelegram(msg)
	}
	if a.cfg.SMTPHost != "" && a.cfg.EmailTo != "" {
		go a.sendEmail(t, msg)
	}
}

func (a *alerter) sendWebhook(msg string) {
	// superset payload: Slack (text), Discord (content), generic (message)
	body, _ := json.Marshal(map[string]string{
		"text":    msg,
		"content": msg,
		"message": msg,
	})
	resp, err := a.client.Post(a.cfg.WebhookURL, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Printf("[alert/webhook] %v", err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("[alert/webhook] status %d", resp.StatusCode)
	}
}

func (a *alerter) sendTelegram(msg string) {
	url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage?chat_id=%s&text=%s",
		a.cfg.TGToken, a.cfg.TGChat, url.QueryEscape(msg))
	resp, err := a.client.Get(url)
	if err != nil {
		log.Printf("[alert/telegram] %v", err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("[alert/telegram] status %d", resp.StatusCode)
	}
}

func (a *alerter) sendEmail(t Threat, msg string) {
	addr := fmt.Sprintf("%s:%d", a.cfg.SMTPHost, a.cfg.SMTPPort)
	if a.cfg.SMTPPort == 0 {
		addr = a.cfg.SMTPHost + ":587"
	}
	from := a.cfg.EmailFrom
	if from == "" {
		from = "netscope@localhost"
	}
	endpoint := t.Src
	if t.Dir == "out" {
		endpoint = "to " + t.Src // destination, not source
	}
	headers := fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: [NetScope][%s] %s — %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		from, a.cfg.EmailTo, strings.ToUpper(t.Severity), t.Kind, endpoint, msg)

	auth := smtp.PlainAuth("", a.cfg.SMTPUser, a.cfg.SMTPPass, a.cfg.SMTPHost)
	if err := smtp.SendMail(addr, auth, from, []string{a.cfg.EmailTo}, []byte(headers)); err != nil {
		log.Printf("[alert/email] %v", err)
	}
}
