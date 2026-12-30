package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/client"
	"github.com/emersion/go-message/mail"
	"github.com/gorcon/rcon"
	_ "modernc.org/sqlite"
)

type Config struct {
	IMAPAddr       string
	IMAPUser       string
	IMAPPass       string
	IMAPSkipVerify bool
	RCONAddr       string
	RCONPass       string
	GotifyURL      string
	GotifyToken    string
	PublicBaseURL  string
	HTTPAddr       string
	ActionSecret   string
	DBPath         string
	PollInterval   time.Duration
	MaxPerSender   int
	AllowedDomains []string
	RequireAuth    bool
}

var nickRe = regexp.MustCompile(`^[A-Za-z0-9_]{3,16}$`)

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func mustEnv(k string) string {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		log.Fatalf("missing required environment variable: %s", k)
	}
	return v
}

func loadConfig() Config {
	poll, _ := strconv.Atoi(envOr("POLL_INTERVAL_SECONDS", "15"))
	if poll < 5 {
		poll = 15
	}
	maxPer, _ := strconv.Atoi(envOr("MAX_PER_SENDER", "2"))
	if maxPer < 1 {
		maxPer = 2
	}
	var domains []string
	for _, d := range strings.Split(os.Getenv("ALLOWED_DOMAINS"), ",") {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			domains = append(domains, d)
		}
	}
	return Config{
		IMAPAddr:       mustEnv("IMAP_ADDR"),
		IMAPUser:       mustEnv("IMAP_USER"),
		IMAPPass:       mustEnv("IMAP_PASS"),
		IMAPSkipVerify: strings.EqualFold(os.Getenv("IMAP_TLS_SKIP_VERIFY"), "true"),
		RCONAddr:       mustEnv("RCON_ADDR"),
		RCONPass:       mustEnv("RCON_PASS"),
		GotifyURL:      strings.TrimRight(mustEnv("GOTIFY_URL"), "/"),
		GotifyToken:    mustEnv("GOTIFY_TOKEN"),
		PublicBaseURL:  strings.TrimRight(mustEnv("PUBLIC_BASE_URL"), "/"),
		HTTPAddr:       envOr("HTTP_ADDR", "127.0.0.1:8086"),
		ActionSecret:   mustEnv("ACTION_SECRET"),
		DBPath:         envOr("DB_PATH", "/data/whitelist.db"),
		PollInterval:   time.Duration(poll) * time.Second,
		MaxPerSender:   maxPer,
		AllowedDomains: domains,
		RequireAuth:    strings.EqualFold(os.Getenv("REQUIRE_AUTH_PASS"), "true"),
	}
}

func initDB(path string) *sql.DB {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	schema := `
	CREATE TABLE IF NOT EXISTS additions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		sender TEXT NOT NULL,
		nickname TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		removed_at DATETIME
	);
	CREATE TABLE IF NOT EXISTS banned_senders (
		sender TEXT PRIMARY KEY,
		banned_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS audit_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		action TEXT NOT NULL,
		sender TEXT NOT NULL,
		nickname TEXT NOT NULL,
		rcon_response TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`
	if _, err := db.Exec(schema); err != nil {
		log.Fatalf("init schema: %v", err)
	}
	return db
}

func signID(secret string, id int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("remove:%d", id)))
	return hex.EncodeToString(mac.Sum(nil))
}

func rconExec(cfg Config, cmd string) (string, error) {
	conn, err := rcon.Dial(cfg.RCONAddr, cfg.RCONPass)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return conn.Execute(cmd)
}

func sendGotify(cfg Config, title, msg string) error {
	payload := map[string]any{
		"title":    title,
		"message":  msg,
		"priority": 6,
		"extras": map[string]any{
			"client::display": map[string]string{"contentType": "text/markdown"},
		},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest("POST", cfg.GotifyURL+"/message", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gotify-Key", cfg.GotifyToken)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("gotify HTTP %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

// extractNick accepts the nickname only if the whole subject (or the first
// non-empty body line) is a valid Minecraft Java nickname.
func extractNick(subject, body string) string {
	if s := strings.TrimSpace(subject); nickRe.MatchString(s) {
		return s
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if nickRe.MatchString(line) {
			return line
		}
		break
	}
	return ""
}

func domainAllowed(cfg Config, sender string) bool {
	if len(cfg.AllowedDomains) == 0 {
		return true
	}
	at := strings.LastIndex(sender, "@")
	if at < 0 {
		return false
	}
	domain := sender[at+1:]
	for _, d := range cfg.AllowedDomains {
		if domain == d {
			return true
		}
	}
	return false
}

func authPassed(hdr string) bool {
	h := strings.ToLower(hdr)
	return strings.Contains(h, "dkim=pass") || strings.Contains(h, "spf=pass")
}

func processMail(cfg Config, db *sql.DB) error {
	c, err := client.DialTLS(cfg.IMAPAddr, &tls.Config{InsecureSkipVerify: cfg.IMAPSkipVerify})
	if err != nil {
		return fmt.Errorf("imap dial: %w", err)
	}
	defer c.Logout()

	if err := c.Login(cfg.IMAPUser, cfg.IMAPPass); err != nil {
		return fmt.Errorf("imap login: %w", err)
	}
	if _, err := c.Select("INBOX", false); err != nil {
		return fmt.Errorf("select INBOX: %w", err)
	}

	criteria := imap.NewSearchCriteria()
	criteria.WithoutFlags = []string{imap.SeenFlag}
	uids, err := c.UidSearch(criteria)
	if err != nil || len(uids) == 0 {
		return err
	}

	seqset := new(imap.SeqSet)
	seqset.AddNum(uids...)
	section := &imap.BodySectionName{Peek: true}
	messages := make(chan *imap.Message, 10)
	done := make(chan error, 1)
	go func() {
		done <- c.UidFetch(seqset, []imap.FetchItem{imap.FetchUid, section.FetchItem()}, messages)
	}()

	var handled []uint32
	for msg := range messages {
		r := msg.GetBody(section)
		if r == nil {
			continue
		}
		mr, err := mail.CreateReader(r)
		if err != nil {
			log.Printf("mail parse error: %v", err)
			handled = append(handled, msg.Uid)
			continue
		}
		addrs, _ := mr.Header.AddressList("From")
		if len(addrs) == 0 {
			handled = append(handled, msg.Uid)
			continue
		}
		sender := strings.ToLower(strings.TrimSpace(addrs[0].Address))
		subject, _ := mr.Header.Subject()
		authHdr := mr.Header.Get("Authentication-Results")

		var body string
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			if h, ok := p.Header.(*mail.InlineHeader); ok {
				ct, _, _ := h.ContentType()
				if ct != "text/plain" {
					continue
				}
				b, _ := io.ReadAll(io.LimitReader(p.Body, 4096))
				body += "\n" + string(b)
			}
		}

		if cfg.RequireAuth && !authPassed(authHdr) {
			log.Printf("ignoring %s: no SPF/DKIM pass in Authentication-Results", sender)
			handled = append(handled, msg.Uid)
			continue
		}
		if handleRequest(cfg, db, sender, subject, body) {
			handled = append(handled, msg.Uid)
		}
	}
	if err := <-done; err != nil {
		return err
	}

	if len(handled) > 0 {
		set := new(imap.SeqSet)
		set.AddNum(handled...)
		op := imap.FormatFlagsOp(imap.AddFlags, true)
		if err := c.UidStore(set, op, []interface{}{imap.SeenFlag}, nil); err != nil {
			return fmt.Errorf("mark seen: %w", err)
		}
	}
	return nil
}

// handleRequest returns false only for temporary errors (the mail is retried).
func handleRequest(cfg Config, db *sql.DB, sender, subject, body string) bool {
	if !domainAllowed(cfg, sender) {
		log.Printf("ignoring sender from disallowed domain: %s", sender)
		return true
	}

	var banned int
	_ = db.QueryRow(`SELECT COUNT(*) FROM banned_senders WHERE sender = ?`, sender).Scan(&banned)
	if banned > 0 {
		log.Printf("ignoring banned sender: %s", sender)
		return true
	}

	var count int
	_ = db.QueryRow(`SELECT COUNT(*) FROM additions WHERE sender = ?`, sender).Scan(&count)
	if count >= cfg.MaxPerSender {
		log.Printf("sender %s reached the limit (%d)", sender, count)
		return true
	}

	nick := extractNick(subject, body)
	if nick == "" {
		log.Printf("no valid nickname from %s", sender)
		return true
	}

	resp, err := rconExec(cfg, "whitelist add "+nick)
	if err != nil {
		log.Printf("rcon error for %s (will retry): %v", nick, err)
		return false
	}
	respClean := strings.TrimSpace(resp)

	// Only real changes are counted, audited and notified.
	if !strings.Contains(strings.ToLower(respClean), "added") {
		log.Printf("no whitelist change for %s (%s): %s", nick, sender, respClean)
		return true
	}

	res, err := db.Exec(`INSERT INTO additions (sender, nickname) VALUES (?, ?)`, sender, nick)
	if err != nil {
		log.Printf("db insert: %v", err)
		return true
	}
	id, _ := res.LastInsertId()
	_, _ = db.Exec(`INSERT INTO audit_log (action, sender, nickname, rcon_response) VALUES ('add', ?, ?, ?)`, sender, nick, respClean)

	link := fmt.Sprintf("%s/remove?id=%d&sig=%s", cfg.PublicBaseURL, id, signID(cfg.ActionSecret, id))
	msg := fmt.Sprintf("Added **%s** (requested by `%s`, %d/%d).\n\n[Remove and permanently ban sender](%s)",
		nick, sender, count+1, cfg.MaxPerSender, link)
	if err := sendGotify(cfg, "Minecraft whitelist: player added", msg); err != nil {
		log.Printf("gotify error: %v", err)
	}
	return true
}

func startHTTP(cfg Config, db *sql.DB) {
	http.HandleFunc("/remove", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		sig := r.URL.Query().Get("sig")
		if err != nil || !hmac.Equal([]byte(sig), []byte(signID(cfg.ActionSecret, id))) {
			http.Error(w, "Invalid link", http.StatusForbidden)
			return
		}

		var sender, nick string
		var removedAt sql.NullString
		err = db.QueryRow(`SELECT sender, nickname, removed_at FROM additions WHERE id = ?`, id).Scan(&sender, &nick, &removedAt)
		if err != nil {
			http.Error(w, "Record not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if removedAt.Valid {
			fmt.Fprintf(w, "<p>Already removed %s and banned %s.</p>", html.EscapeString(nick), html.EscapeString(sender))
			return
		}

		// GET only shows a confirmation page, so link previews cannot trigger it.
		if r.Method != http.MethodPost {
			fmt.Fprintf(w, `<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<h3>Remove %s and ban %s?</h3>
<form method="POST"><button type="submit" style="padding:12px 20px;font-size:16px">Confirm</button></form>`,
				html.EscapeString(nick), html.EscapeString(sender))
			return
		}

		resp, err := rconExec(cfg, "whitelist remove "+nick)
		if err != nil {
			http.Error(w, "RCON error", http.StatusBadGateway)
			return
		}
		respClean := strings.TrimSpace(resp)

		_, _ = db.Exec(`UPDATE additions SET removed_at = CURRENT_TIMESTAMP WHERE id = ?`, id)
		_, _ = db.Exec(`INSERT OR IGNORE INTO banned_senders (sender) VALUES (?)`, sender)
		if strings.Contains(strings.ToLower(respClean), "removed") {
			_, _ = db.Exec(`INSERT INTO audit_log (action, sender, nickname, rcon_response) VALUES ('remove_ban', ?, ?, ?)`, sender, nick, respClean)
		}
		fmt.Fprintf(w, "<p>Removed %s and permanently banned %s.</p>", html.EscapeString(nick), html.EscapeString(sender))
	})

	log.Printf("HTTP action server listening on %s", cfg.HTTPAddr)
	if err := http.ListenAndServe(cfg.HTTPAddr, nil); err != nil {
		log.Fatalf("http server: %v", err)
	}
}

func main() {
	cfg := loadConfig()
	db := initDB(cfg.DBPath)
	defer db.Close()

	go startHTTP(cfg, db)

	log.Printf("Polling %s every %s", cfg.IMAPUser, cfg.PollInterval)
	for {
		if err := processMail(cfg, db); err != nil {
			log.Printf("poll error: %v", err)
		}
		time.Sleep(cfg.PollInterval)
	}
}
