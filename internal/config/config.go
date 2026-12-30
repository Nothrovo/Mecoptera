package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config holds runtime configuration for the Diptera v3 server and worker.
type Config struct {
	Host            string
	Port            int
	StaticDir       string
	DatabaseURL     string
	PGHost          string
	PGPort          int
	PGDatabase         string
	PGDatabaseCore     string
	PGDatabaseASOC     string
	PGDatabaseSOC      string
	PGDatabasePOC      string
	PGUser             string
	PGPassword         string
	PGSSL              bool
	DipteraPeerURL     string
	PeerInternalSecret string
	MasterKey          string
	SandboxMode     bool
	SandboxEnvSet   bool
	A30OllamaURL    string
	GTXOllamaURL    string
	IPIntelURL                 string
	NeuropteraURL              string
	PlecopteraAPIURL           string
	PlecopteraAPIKey           string
	PlecopteraAnalystEmail     string
	PlecopteraLookupMode       string
	PlecopteraIPSources        string
	PlecopteraHashSources      string
	PlecopteraCVESources       string
	GotenbergURL               string
	IRISBaseURL     string
	SOCIRISBaseURL  string
	POCIRISBaseURL  string
	AuthEnabled       bool
	SessionTTLHours   int
	CookieSecure      bool
	TrustProxy        bool
	IRISVerifyTLS     bool
	AdminUsername     string
	AdminPassword     string
	AdminPasswordHash string
	AdminDisplayName  string
	WazuhIndexerURL            string
	WazuhUsername              string
	WazuhPassword              string
	WazuhIndexPattern          string
	WazuhVerifyTLS             bool
	SocFeedEnabled             bool
	SocFeedBaseURL             string
	SocFeedAPIKey              string
	SocFeedVerifyTLS           bool
	SocFeedTimeoutSeconds      int
	SocFeedSyncIntervalSeconds int
}

// Load reads environment variables and returns validated runtime configuration.
func Load() Config {
	port := envInt("APP_PORT", envInt("PORT", 8788))
	cfg := Config{
		Host:              envStr("HOST", "0.0.0.0"),
		Port:              port,
		StaticDir:         envStr("STATIC_DIR", "./web/dist"),
		DatabaseURL:       strings.TrimSpace(os.Getenv("DATABASE_URL")),
		PGHost:            strings.TrimSpace(os.Getenv("PGHOST")),
		PGPort:            envInt("PGPORT", 5432),
		PGDatabase:         envStr("PGDATABASE", envStr("POSTGRES_DB", "mecoptera")),
		PGDatabaseCore:     strings.TrimSpace(os.Getenv("PGDATABASE_CORE")),
		PGDatabaseASOC:     strings.TrimSpace(os.Getenv("PGDATABASE_ASOC")),
		PGDatabaseSOC:      strings.TrimSpace(os.Getenv("PGDATABASE_SOC")),
		PGDatabasePOC:      strings.TrimSpace(os.Getenv("PGDATABASE_POC")),
		PGUser:             envStr("PGUSER", envStr("POSTGRES_USER", "mecoptera")),
		PGPassword:         os.Getenv("PGPASSWORD"),
		PGSSL:              envBool("PGSSL", false),
		DipteraPeerURL:     strings.TrimRight(strings.TrimSpace(os.Getenv("DIPTERA_PEER_URL")), "/"),
		PeerInternalSecret: strings.TrimSpace(os.Getenv("PEER_INTERNAL_SECRET")),
		MasterKey:          envStr("MECOPTERA_MASTER_KEY", strings.TrimSpace(os.Getenv("DIPTERA_MASTER_KEY"))),
		SandboxMode:       envBool("SANDBOX_MODE", true),
		SandboxEnvSet:     hasEnv("SANDBOX_MODE"),
		A30OllamaURL:      strings.TrimRight(envStr("A30_OLLAMA_URL", "http://localhost:11434"), "/"),
		GTXOllamaURL:      strings.TrimRight(strings.TrimSpace(os.Getenv("GTX_OLLAMA_URL")), "/"),
		IPIntelURL:                 strings.TrimRight(strings.TrimSpace(os.Getenv("IP_INTEL_URL")), "/"),
		NeuropteraURL:              strings.TrimRight(envStr("NEUROPTERA_BASE_URL", strings.TrimSpace(os.Getenv("NEUROPETRA_BASE_URL"))), "/"),
		PlecopteraAPIURL:           strings.TrimRight(strings.TrimSpace(os.Getenv("PLECOPTERA_API_URL")), "/"),
		PlecopteraAPIKey:           strings.TrimSpace(os.Getenv("PLECOPTERA_API_KEY")),
		PlecopteraAnalystEmail:     strings.TrimSpace(os.Getenv("PLECOPTERA_ANALYST_EMAIL")),
		PlecopteraLookupMode:       envStr("PLECOPTERA_LOOKUP_MODE", "auto"),
		PlecopteraIPSources:        envStr("PLECOPTERA_IP_SOURCES", "abuseipdb,ipapi_is,shodan_internetdb,virustotal"),
		PlecopteraHashSources:      envStr("PLECOPTERA_HASH_SOURCES", "circl_hashlookup,malwarebazaar,threatfox,virustotal"),
		PlecopteraCVESources:       envStr("PLECOPTERA_CVE_SOURCES", "nvd_cve,cisa_kev,first_epss,mitre_cwe"),
		GotenbergURL:               strings.TrimRight(envStr("GOTENBERG_URL", "http://gotenberg:3000"), "/"),
		IRISBaseURL:       strings.TrimRight(strings.TrimSpace(os.Getenv("ASOC_IRIS_BASE_URL")), "/"),
		SOCIRISBaseURL:    strings.TrimRight(strings.TrimSpace(os.Getenv("SOC_IRIS_BASE_URL")), "/"),
		POCIRISBaseURL:    strings.TrimRight(strings.TrimSpace(os.Getenv("POC_IRIS_BASE_URL")), "/"),
		AuthEnabled:       envBool("AUTH_ENABLED", true),
		SessionTTLHours:   envInt("SESSION_TTL_HOURS", 168),
		CookieSecure:      envBool("COOKIE_SECURE", false),
		TrustProxy:        envBool("TRUST_PROXY", false),
		IRISVerifyTLS:     envBool("IRIS_VERIFY_TLS", true),
		AdminUsername:     envStr("ADMIN_USERNAME", "admin"),
		AdminPassword:     os.Getenv("ADMIN_PASSWORD"),
		AdminPasswordHash: strings.TrimSpace(os.Getenv("ADMIN_PASSWORD_HASH")),
		AdminDisplayName:  envStr("ADMIN_DISPLAY_NAME", "Administrator"),
		WazuhIndexerURL:            strings.TrimRight(strings.TrimSpace(os.Getenv("WAZUH_INDEXER_URL")), "/"),
		WazuhUsername:              strings.TrimSpace(os.Getenv("WAZUH_USERNAME")),
		WazuhPassword:              os.Getenv("WAZUH_PASSWORD"),
		WazuhIndexPattern:          envStr("WAZUH_INDEX_PATTERN", "wazuh-alerts-*"),
		WazuhVerifyTLS:             envBool("WAZUH_VERIFY_TLS", true),
		SocFeedEnabled:             envBool("SOC_FEED_ENABLED", false),
		SocFeedBaseURL:             strings.TrimRight(strings.TrimSpace(os.Getenv("SOC_FEED_BASE_URL")), "/"),
		SocFeedAPIKey:              strings.TrimSpace(os.Getenv("SOC_FEED_API_KEY")),
		SocFeedVerifyTLS:           envBool("SOC_FEED_VERIFY_TLS", true),
		SocFeedTimeoutSeconds:      envInt("SOC_FEED_TIMEOUT_SECONDS", 30),
		SocFeedSyncIntervalSeconds: envInt("SOC_FEED_SYNC_INTERVAL_SECONDS", 15),
	}
	if cfg.PGPassword == "" {
		cfg.PGPassword = os.Getenv("POSTGRES_PASSWORD")
	}
	if cfg.PGDatabaseCore == "" {
		cfg.PGDatabaseCore = cfg.PGDatabase
	}
	return cfg
}

// HasDatabase reports whether a PostgreSQL connection target is configured.
func (c Config) HasDatabase() bool {
	return c.DatabaseURL != "" || c.PGHost != ""
}

// HasSplitWorkspaceDBs reports whether separate per-workspace PostgreSQL databases are configured.
func (c Config) HasSplitWorkspaceDBs() bool {
	return strings.TrimSpace(c.PGDatabaseASOC) != "" ||
		strings.TrimSpace(c.PGDatabaseSOC) != "" ||
		strings.TrimSpace(c.PGDatabasePOC) != ""
}

// PostgresDSNForDB returns the normalized PostgreSQL DSN targeting the given database name.
func (c Config) PostgresDSNForDB(dbName string) string {
	targetDB := strings.TrimSpace(dbName)
	if targetDB == "" {
		targetDB = c.PGDatabaseCore
	}
	if targetDB == "" {
		targetDB = c.PGDatabase
	}
	if c.DatabaseURL != "" {
		u, err := url.Parse(c.DatabaseURL)
		if err == nil && targetDB != "" {
			u.Path = "/" + targetDB
			return u.String()
		}
		return c.DatabaseURL
	}
	host := c.PGHost
	if host == "" {
		host = "127.0.0.1"
	}
	sslMode := "disable"
	if c.PGSSL {
		sslMode = "require"
	}
	u := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(c.PGUser, c.PGPassword),
		Host:   fmt.Sprintf("%s:%d", host, c.PGPort),
		Path:   "/" + targetDB,
	}
	q := u.Query()
	q.Set("sslmode", sslMode)
	u.RawQuery = q.Encode()
	return u.String()
}

// PostgresDSN returns the normalized PostgreSQL connection string for the primary/core database.
func (c Config) PostgresDSN() string {
	return c.PostgresDSNForDB(c.PGDatabaseCore)
}

// ListenAddr returns host:port for the HTTP server.
func (c Config) ListenAddr() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

func envStr(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return v
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return fallback
	}
}

func hasEnv(key string) bool {
	v, ok := os.LookupEnv(key)
	return ok && strings.TrimSpace(v) != ""
}
