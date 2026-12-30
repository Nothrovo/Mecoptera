package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/actor"
	"github.com/HETSHI-PLAY/diptera/internal/ai"
	"github.com/HETSHI-PLAY/diptera/internal/api"
	"github.com/HETSHI-PLAY/diptera/internal/approval"
	"github.com/HETSHI-PLAY/diptera/internal/audit"
	"github.com/HETSHI-PLAY/diptera/internal/auth"
	"github.com/HETSHI-PLAY/diptera/internal/config"
	"github.com/HETSHI-PLAY/diptera/internal/console"
	"github.com/HETSHI-PLAY/diptera/internal/crypto"
	"github.com/HETSHI-PLAY/diptera/internal/db"
	"github.com/HETSHI-PLAY/diptera/internal/delivery"
	"github.com/HETSHI-PLAY/diptera/internal/enrich"
	"github.com/HETSHI-PLAY/diptera/internal/health"
	"github.com/HETSHI-PLAY/diptera/internal/iris"
	"github.com/HETSHI-PLAY/diptera/internal/pipeline"
	"github.com/HETSHI-PLAY/diptera/internal/retention"
	"github.com/HETSHI-PLAY/diptera/internal/secrets"
	"github.com/HETSHI-PLAY/diptera/internal/socfeed"
	"github.com/HETSHI-PLAY/diptera/internal/sse"
	"github.com/HETSHI-PLAY/diptera/internal/studio"
)

func main() {
	backfillActors := flag.Bool("backfill-actors", false, "Run idempotent history_entries -> case_indicators actor backfill and exit")
	hashPasswordFlag := flag.Bool("hash-password", false, "Generate an scrypt ADMIN_PASSWORD_HASH from MECOPTERA_HASH_PASSWORD or stdin and exit")
	flag.Parse()

	if *hashPasswordFlag {
		pw := strings.TrimSpace(os.Getenv("MECOPTERA_HASH_PASSWORD"))
		if pw == "" {
			scanner := bufio.NewScanner(os.Stdin)
			if scanner.Scan() {
				pw = strings.TrimSpace(scanner.Text())
			}
		}
		if len(pw) < 8 {
			log.Fatal("password must be at least 8 characters")
		}
		h, err := auth.HashPassword(pw)
		if err != nil {
			log.Fatalf("hash password: %v", err)
		}
		fmt.Println(h)
		return
	}

	cfg := config.Load()

	masterKey := cfg.MasterKey
	if masterKey == "" {
		if !cfg.SandboxMode {
			log.Fatal("MECOPTERA_MASTER_KEY (or DIPTERA_MASTER_KEY) is required when SANDBOX_MODE=false")
		}
		masterKey = "mecoptera-sandbox-dev-master-key-change-me"
		log.Println("[WARN] MECOPTERA_MASTER_KEY not set; using sandbox fallback key")
	}
	cipher, err := crypto.NewCipher(masterKey)
	if err != nil {
		log.Fatalf("initialize secret cipher: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dbRouter, err := db.ConnectRouterWithRetry(ctx, cfg)
	if err != nil {
		log.Fatalf("connect database: %v", err)
	}
	var pool = dbRouter.Core()

	authStore := auth.NewStore(pool, cfg.SessionTTLHours)
	auditRec := audit.NewRecorder(pool)
	sseHub := sse.NewHub()
	consoleRing := console.NewRingBuffer(100, sseHub)
	secretStore := secrets.NewStore(pool, cipher)
	socFeedSyncer := socfeed.NewSyncer(pool, secretStore, cfg, sseHub, consoleRing)
	studioSvc := studio.NewService(pool)
	runtimeState := config.NewRuntimeState(cfg.SandboxMode)

	gpuSched := ai.NewGPUScheduler()
	ollamaClient := ai.NewOllamaClient(300 * time.Second)
	enricher := enrich.NewEnricher(cfg.IPIntelURL, cfg.SandboxMode)
	enricher.SetSandboxResolver(runtimeState.IsSandbox)
	enricher.SetAbuseKeyResolver(func(c context.Context) string {
		if k, ok, err := secretStore.Get(c, "abuseipdb_api_key"); err == nil && ok {
			return k
		}
		return os.Getenv("ABUSEIPDB_API_KEY")
	})
	enricher.SetVirusTotalKeyResolver(func(c context.Context) string {
		if k, ok, err := secretStore.Get(c, "virustotal_api_key"); err == nil && ok && strings.TrimSpace(k) != "" {
			return k
		}
		return os.Getenv("VIRUSTOTAL_API_KEY")
	})
	enricher.SetIPIntelURLResolver(func(c context.Context) string {
		if pool != nil {
			qCtx, cancel := context.WithTimeout(c, 1500*time.Millisecond)
			defer cancel()
			var raw []byte
			if err := pool.QueryRow(qCtx, `SELECT value_json FROM pipeline_configs WHERE key = 'runtime'`).Scan(&raw); err == nil && len(raw) > 0 {
				var rt struct {
					IPIntelURL string `json:"ipIntelUrl"`
				}
				if json.Unmarshal(raw, &rt) == nil && strings.TrimSpace(rt.IPIntelURL) != "" {
					return strings.TrimRight(strings.TrimSpace(rt.IPIntelURL), "/")
				}
			}
		}
		return cfg.IPIntelURL
	})
	enricher.SetPlecopteraConfigResolver(func(c context.Context) enrich.PlecopteraConfig {
		pc := enrich.PlecopteraConfig{
			APIURL:       cfg.PlecopteraAPIURL,
			APIKey:       cfg.PlecopteraAPIKey,
			AnalystEmail: cfg.PlecopteraAnalystEmail,
			LookupMode:   cfg.PlecopteraLookupMode,
			IPSources:    enrich.ParseCSVList(cfg.PlecopteraIPSources, enrich.DefaultPlecopteraIPSources),
			HashSources:  enrich.ParseCSVList(cfg.PlecopteraHashSources, enrich.DefaultPlecopteraHashSources),
			CVESources:   enrich.ParseCSVList(cfg.PlecopteraCVESources, enrich.DefaultPlecopteraCVESources),
		}
		if k, ok, err := secretStore.Get(c, "plecoptera_api_key"); err == nil && ok && strings.TrimSpace(k) != "" {
			pc.APIKey = strings.TrimSpace(k)
		}
		if pool != nil {
			qCtx, cancel := context.WithTimeout(c, 1500*time.Millisecond)
			defer cancel()
			var raw []byte
			if err := pool.QueryRow(qCtx, `SELECT value_json FROM pipeline_configs WHERE key = 'runtime'`).Scan(&raw); err == nil && len(raw) > 0 {
				var rt struct {
					PlecopteraAPIURL       string `json:"plecopteraApiUrl"`
					PlecopteraAnalystEmail string `json:"plecopteraAnalystEmail"`
					PlecopteraLookupMode   string `json:"plecopteraLookupMode"`
					PlecopteraIPSources    string `json:"plecopteraIpSources"`
					PlecopteraHashSources  string `json:"plecopteraHashSources"`
					PlecopteraCVESources   string `json:"plecopteraCveSources"`
				}
				if json.Unmarshal(raw, &rt) == nil {
					if v := strings.TrimRight(strings.TrimSpace(rt.PlecopteraAPIURL), "/"); v != "" {
						pc.APIURL = v
					}
					if v := strings.TrimSpace(rt.PlecopteraAnalystEmail); v != "" {
						pc.AnalystEmail = v
					}
					if v := strings.TrimSpace(rt.PlecopteraLookupMode); v != "" {
						pc.LookupMode = v
					}
					if strings.TrimSpace(rt.PlecopteraIPSources) != "" {
						pc.IPSources = enrich.ParseCSVList(rt.PlecopteraIPSources, enrich.DefaultPlecopteraIPSources)
					}
					if strings.TrimSpace(rt.PlecopteraHashSources) != "" {
						pc.HashSources = enrich.ParseCSVList(rt.PlecopteraHashSources, enrich.DefaultPlecopteraHashSources)
					}
					if strings.TrimSpace(rt.PlecopteraCVESources) != "" {
						pc.CVESources = enrich.ParseCSVList(rt.PlecopteraCVESources, enrich.DefaultPlecopteraCVESources)
					}
				}
			}
		}
		return pc
	})

	irisClient := iris.NewClient(cfg.IRISBaseURL, os.Getenv("IRIS_API_KEY"), cfg.SandboxMode)
	irisClient.SetVerifyTLS(cfg.IRISVerifyTLS)
	irisClient.SetSandboxResolver(runtimeState.IsSandbox)
	irisClient.SetBaseURLResolver(func(c context.Context, ws string) string {
		target := cfg.IRISBaseURL
		switch ws {
		case "soc":
			target = cfg.SOCIRISBaseURL
		case "poc":
			target = cfg.POCIRISBaseURL
		}
		if pool != nil {
			qCtx, cancel := context.WithTimeout(c, 1500*time.Millisecond)
			defer cancel()
			var raw []byte
			if err := pool.QueryRow(qCtx, `SELECT value_json FROM pipeline_configs WHERE key = 'runtime'`).Scan(&raw); err == nil && len(raw) > 0 {
				var rt struct {
					IRISBaseURL    string `json:"irisBaseUrl"`
					SOCIRISBaseURL string `json:"socIrisBaseUrl"`
					POCIRISBaseURL string `json:"pocIrisBaseUrl"`
				}
				if json.Unmarshal(raw, &rt) == nil {
					switch ws {
					case "soc":
						if u := strings.TrimRight(strings.TrimSpace(rt.SOCIRISBaseURL), "/"); u != "" {
							return u
						}
					case "poc":
						if u := strings.TrimRight(strings.TrimSpace(rt.POCIRISBaseURL), "/"); u != "" {
							return u
						}
					default:
						if u := strings.TrimRight(strings.TrimSpace(rt.IRISBaseURL), "/"); u != "" {
							return u
						}
					}
				}
			}
		}
		return target
	})
	irisClient.SetVerifyTLSResolver(func(c context.Context, ws string) bool {
		if pool != nil {
			qCtx, cancel := context.WithTimeout(c, 1500*time.Millisecond)
			defer cancel()
			var raw []byte
			if err := pool.QueryRow(qCtx, `SELECT value_json FROM pipeline_configs WHERE key = 'runtime'`).Scan(&raw); err == nil && len(raw) > 0 {
				var rt struct {
					IRISVerifyTLS    *bool `json:"irisVerifyTls"`
					SOCIRISVerifyTLS *bool `json:"socIrisVerifyTls"`
					POCIRISVerifyTLS *bool `json:"pocIrisVerifyTls"`
				}
				if json.Unmarshal(raw, &rt) == nil {
					switch ws {
					case "soc":
						if rt.SOCIRISVerifyTLS != nil {
							return *rt.SOCIRISVerifyTLS
						}
					case "poc":
						if rt.POCIRISVerifyTLS != nil {
							return *rt.POCIRISVerifyTLS
						}
					default:
						if rt.IRISVerifyTLS != nil {
							return *rt.IRISVerifyTLS
						}
					}
				}
			}
		}
		return cfg.IRISVerifyTLS
	})
	irisClient.SetAPIKeyResolver(func(c context.Context) string {
		switch iris.WorkspaceFromContext(c) {
		case "soc":
			if k, ok, err := secretStore.Get(c, "soc_iris_api_key"); err == nil && ok {
				return k
			}
			return os.Getenv("SOC_IRIS_API_KEY")
		case "poc":
			if k, ok, err := secretStore.Get(c, "poc_iris_api_key"); err == nil && ok {
				return k
			}
			return os.Getenv("POC_IRIS_API_KEY")
		default:
			if k, ok, err := secretStore.Get(c, "iris_api_key"); err == nil && ok {
				return k
			}
			return os.Getenv("IRIS_API_KEY")
		}
	})

	googleOAuth := delivery.NewGoogleOAuthManager(secretStore)
	healthChecker := health.NewChecker(pool, cfg, ollamaClient, googleOAuth)
	healthChecker.SetDBRouter(dbRouter)
	healthChecker.SetSandboxResolver(runtimeState.IsSandbox)
	healthChecker.SetIRISClient(irisClient)
	healthChecker.SetEnricher(enricher)
	healthChecker.SetSecrets(secretStore)
	pruner := retention.NewPruner(pool, auditRec, consoleRing)
	pruner.SetDBRouter(dbRouter)

	delivOrch := delivery.NewOrchestrator(
		pool,
		cfg,
		irisClient,
		delivery.NewGotenbergClient(cfg.GotenbergURL),
		googleOAuth,
		delivery.NewGoogleDriveClient(""),
		delivery.NewGoogleSheetsClient(""),
		delivery.NewTelegramClient(""),
		secretStore,
		sseHub,
	)
	delivOrch.SetDBRouter(dbRouter)
	delivOrch.SetSandboxResolver(runtimeState.IsSandbox)
	delivOrch.SetConsole(consoleRing)

	worker := pipeline.NewWorker(pool, cfg, gpuSched, ollamaClient, enricher, irisClient, sseHub)
	worker.SetDBRouter(dbRouter)
	worker.SetSandboxResolver(runtimeState.IsSandbox)
	worker.SetDeliveryTrigger(delivOrch)
	worker.SetConsole(consoleRing)

	approvalSvc := approval.NewService(pool, cfg, irisClient, delivOrch, gpuSched, ollamaClient, auditRec, sseHub)
	approvalSvc.SetDBRouter(dbRouter)
	approvalSvc.SetSandboxResolver(runtimeState.IsSandbox)
	approvalSvc.SetWorker(worker)
	approvalSvc.SetConsole(consoleRing)
	deadlineSched := approval.NewDeadlineScheduler(pool, cfg, irisClient, delivOrch, auditRec, sseHub)
	deadlineSched.SetDBRouter(dbRouter)
	deadlineSched.SetSandboxResolver(runtimeState.IsSandbox)

	if dbRouter != nil {
		defer dbRouter.Close()
		if err := db.RunRouterMigrations(ctx, dbRouter); err != nil {
			log.Fatalf("run migrations: %v", err)
		}
		if *backfillActors {
			res, bfErr := actor.BackfillFromHistoryRouted(ctx, dbRouter)
			if bfErr != nil {
				log.Fatalf("backfill actors: %v", bfErr)
			}
			log.Printf("[INFO] actor backfill completed: scannedHistory=%d insertedIndicators=%d skippedExisting=%d",
				res.ScannedHistory, res.InsertedIndicators, res.SkippedExisting)
			return
		}
		if err := db.SeedRouterDefaults(ctx, dbRouter, cfg); err != nil {
			log.Fatalf("seed defaults: %v", err)
		}
		if recUpdated, recErr := db.ReconcileV3AlertCountsRouted(ctx, dbRouter); recErr != nil {
			log.Printf("[WARN] reconcile v3 alert counts: %v", recErr)
		} else if recUpdated > 0 {
			log.Printf("[INFO] reconciled v3 daily alert counts (buckets=%d)", recUpdated)
		}
		runtimeState.SyncFromDB(ctx, pool, cfg.SandboxEnvSet)
		if err := authStore.EnsureBootstrapAdmin(ctx, cfg); err != nil {
			log.Fatalf("bootstrap admin: %v", err)
		}
		db.StartSyncListener(ctx, dbRouter, func(workspace, table, op, id string) {
			if sseHub == nil {
				return
			}
			payload := map[string]any{"workspace": workspace, "table": table, "op": op, "id": id}
			switch table {
			case "history_entries":
				sseHub.Publish("history.updated", payload)
			case "approvals":
				sseHub.Publish("approval.updated", payload)
			case "rejections":
				sseHub.Publish("rejection.updated", payload)
			case "workspace_counters":
				sseHub.Publish("counters.updated", payload)
			case "case_queue_jobs", "pipeline_runs":
				sseHub.Publish("queue.updated", payload)
			case "user_activity_days":
				sseHub.Publish("stats.updated", payload)
			}
		})
		worker.Start(ctx)
		deadlineSched.Start(ctx)
		pruner.Start(ctx)
		socFeedSyncer.Start(ctx)
		consoleRing.Log("info", "bootstrap", "Mecoptera Standalone Engine started", map[string]any{"sandbox": runtimeState.IsSandbox(), "multiDb": dbRouter.MultiDB})
		log.Printf("[INFO] PostgreSQL connected (multiDb=%v), migrations, sync listener, bootstrap admin, worker & schedulers started", dbRouter.MultiDB)
	}

	router := api.NewRouter(api.Dependencies{
		Config:        cfg,
		Runtime:       runtimeState,
		Pool:          pool,
		DB:            dbRouter,
		Auth:          authStore,
		Audit:         auditRec,
		SSE:           sseHub,
		GPUSched:      gpuSched,
		Ollama:        ollamaClient,
		Enricher:      enricher,
		IRIS:          irisClient,
		Worker:        worker,
		Approvals:     approvalSvc,
		DeadlineSched: deadlineSched,
		Delivery:      delivOrch,
		GoogleOAuth:   googleOAuth,
		Secrets:       secretStore,
		SocFeedSyncer: socFeedSyncer,
		Studio:        studioSvc,
		Console:       consoleRing,
		HealthChecker: healthChecker,
		Pruner:        pruner,
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr(),
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[INFO] Mecoptera server listening on http://%s (sandbox=%v auth=%v)", cfg.ListenAddr(), runtimeState.IsSandbox(), cfg.AuthEnabled)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("http server error: %v", err)
		}
	case <-ctx.Done():
		log.Println("[INFO] shutting down Mecoptera server & pipeline worker...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("[WARN] graceful shutdown error: %v", err)
		}
		worker.Wait()
		approvalSvc.Wait()
		deadlineSched.Wait()
		pruner.Wait()
		socFeedSyncer.Wait()
	}
}
