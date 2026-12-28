package main

import (
	"context"
	"database/sql"
	"dune/internal/account"
	"dune/internal/collect"
	"dune/internal/db"
	"dune/internal/demo"
	"dune/internal/netguard"
	"dune/internal/notify"
	"dune/internal/ratelimit"
	"dune/internal/schedule"
	"dune/internal/source"
	"dune/internal/source/advisoryfeeds"
	"dune/internal/source/circl"
	"dune/internal/source/csaf"
	"dune/internal/source/cveorg"
	"dune/internal/source/epss"
	"dune/internal/source/euvd"
	"dune/internal/source/exploitdb"
	"dune/internal/source/kev"
	"dune/internal/source/metasploit"
	"dune/internal/source/nuclei"
	"dune/internal/source/nvd"
	"dune/internal/source/osv"
	"dune/internal/source/p0itw"
	"dune/internal/source/poc"
	"dune/internal/source/psirt"
	"dune/internal/store"
	"dune/internal/tz"
	"dune/internal/web"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// version is also the release tag, without the "v".
const version = "1.0.0"

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: dune serve|demo|user|collect|backfill|retitle|rescore|osv-backfill|csaf-refetch|version")
	}
	if os.Args[1] == "version" || os.Args[1] == "-version" || os.Args[1] == "--version" {
		fmt.Println("dune", version)
		return
	}
	if name := env("DUNE_TIMEZONE", ""); name != "" {
		if err := tz.Set(name); err != nil {
			log.Fatalf("DUNE_TIMEZONE: %v", err)
		}
	}
	if os.Args[1] == "demo" {
		os.Exit(serveDemo())
	}
	if v := env("DUNE_NVD_INTERVAL", ""); v != "" {
		every, err := time.ParseDuration(v)
		if err == nil {
			err = schedule.SetEvery(every, "nvd", "nvdhistory")
		}
		if err != nil {
			log.Fatalf("DUNE_NVD_INTERVAL: %v", err)
		}
	}
	d, err := db.Open(env("DUNE_DB", "dune.db"))
	if err != nil {
		log.Fatal(err)
	}
	defer d.Close()
	switch os.Args[1] {
	case "serve":
		os.Exit(serve(d))
	case "user":
		os.Exit(userCmd(account.Store{DB: d}, os.Args[2:]))
	case "collect", "backfill":
		fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
		days := fs.Int("days", 365, "days of history")
		only := fs.String("sources", "", "comma-separated source names (default: all)")
		_ = fs.Parse(os.Args[2:])
		st := store.Store{DB: d}
		collector := newCollector(st)
		var names []string
		if *only != "" {
			names = strings.Split(*only, ",")
		}
		if err := collector.RunSources(context.Background(), os.Args[1] == "backfill", *days, names); err != nil {
			log.Fatal(err)
		}
	case "osv-backfill":
		fs := flag.NewFlagSet("osv-backfill", flag.ExitOnError)
		ecos := fs.String("ecosystems", "", "comma-separated OSV ecosystems (default: language ecosystems)")
		_ = fs.Parse(os.Args[2:])
		var list []string
		if *ecos != "" {
			list = strings.Split(*ecos, ",")
		}
		n, err := (&osv.Source{Store: store.Store{DB: d}}).Backfill(context.Background(), list, log.Printf)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("osv backfill: %d records", n)
	case "csaf-refetch":
		// Read stored CSAF advisories again (e.g. to pick up remediations):
		// rewind the cursors, then run the csaf source until they stop
		// moving. --resume continues an interrupted re-read without rewinding.
		fs := flag.NewFlagSet("csaf-refetch", flag.ExitOnError)
		only := fs.String("providers", "", "comma-separated CSAF providers (default: all)")
		resume := fs.Bool("resume", false, "do not rewind; continue reading from the current cursors")
		limit := fs.Int("limit", 2000, "documents per provider per pass")
		_ = fs.Parse(os.Args[2:])
		var names []string
		if *only != "" {
			names = strings.Split(*only, ",")
		}
		if err := csafRefetch(d, names, *resume, *limit); err != nil {
			log.Fatal(err)
		}
	case "rescore":
		fs := flag.NewFlagSet("rescore", flag.ExitOnError)
		chunk := fs.Int("chunk", 1000, "CVEs per transaction")
		_ = fs.Parse(os.Args[2:])
		n, err := store.Store{DB: d}.RescoreAll(context.Background(), *chunk, time.Now(), func(done int) {
			if done%50000 < *chunk {
				log.Printf("rescored %d CVEs", done)
			}
		})
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("rescored %d CVEs", n)
	case "retitle":
		n, err := retitle(d)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("retitled %d CVEs", n)
	default:
		log.Fatal("unknown command")
	}
}

func csafRefetch(d *sql.DB, names []string, resume bool, limit int) error {
	ctx := context.Background()
	if !resume {
		done, err := csaf.Rewind(ctx, d, nil, names)
		if err != nil {
			return err
		}
		log.Printf("csaf-refetch: rewound %v", done)
		if len(done) == 0 {
			return nil
		}
	}
	c := newCollector(store.Store{DB: d})
	for _, s := range c.Sources {
		if x, ok := s.(*csaf.Source); ok {
			x.Limit = limit
			if len(names) > 0 {
				want := map[string]bool{}
				for _, n := range names {
					want[strings.TrimSpace(n)] = true
				}
				for _, p := range csaf.DefaultProviders {
					if want[p.Name] {
						x.Providers = append(x.Providers, p)
					}
				}
			}
		}
	}
	cursors := func() string {
		var v string
		_ = d.QueryRowContext(ctx, `SELECT COALESCE(group_concat(key||'='||value,' '),'') FROM (SELECT key,value FROM kv_state WHERE key LIKE 'csaf_cursor_%' ORDER BY key)`).Scan(&v)
		return v
	}
	prev := cursors()
	for pass := 1; pass <= 50; pass++ {
		if err := c.RunSources(ctx, false, 0, []string{"csaf"}); err != nil {
			return err
		}
		cur := cursors()
		log.Printf("csaf-refetch: pass %d: %s", pass, cur)
		if cur == prev {
			return nil
		}
		prev = cur
	}
	return nil
}

func newCollector(st store.Store) collect.Collector {
	client := func() *source.HTTPClient { return &source.HTTPClient{} }
	// Without an API key NVD allows 5 requests per 30 s: 100 lookups is about
	// 10 minutes.
	nvdKey := os.Getenv("NVD_API_KEY")
	nvdLookups := 100
	if nvdKey != "" {
		nvdLookups = 500
	}
	nvdSource := &nvd.Source{Store: st, Client: client(), BaseURL: env("DUNE_NVD_URL", ""), APIKey: nvdKey, LookupLimit: envInt("DUNE_NVD_LOOKUP_LIMIT", nvdLookups)}
	sources := []source.Source{
		&kev.Source{Store: st, Client: client(), BaseURL: env("DUNE_KEV_URL", "")},
		nvdSource,
		&epss.Source{Store: st, Client: client(), URL: env("DUNE_EPSS_URL", "")},
		&poc.Source{Store: st, Client: client(), BaseURL: env("DUNE_POC_URL", ""), LocalDir: env("DUNE_POC_DIR", "")},
		&cveorg.Source{Store: st},
		&osv.Source{Store: st},
		&osv.Malware{Store: st},
		&advisoryfeeds.Source{Store: st},
		&psirt.Source{Store: st},
		&euvd.Source{Store: st},
		&circl.Source{Store: st},
		&csaf.Source{Store: st},
		&p0itw.Source{Store: st},
		&exploitdb.Source{Store: st},
		&metasploit.Source{Store: st},
		&nuclei.Source{Store: st},
		&epss.History{Store: st},
	}
	if nvdSource.APIKey != "" {
		// The history API is only practical with a key (rate limits).
		sources = append(sources, &nvd.History{NVD: nvdSource})
	}
	if v := env("DUNE_SOURCES_DISABLED", ""); v != "" {
		off := map[string]bool{}
		for _, n := range strings.Split(v, ",") {
			off[strings.TrimSpace(n)] = true
		}
		kept := sources[:0]
		for _, s := range sources {
			if !off[s.Name()] {
				kept = append(kept, s)
			}
		}
		sources = kept
	}
	return collect.Collector{Store: st, Sources: sources}
}

// env reads a DUNE_* variable. The app was called vulnfeed before, so the old
// VULNFEED_* name still works when the new one is unset.
func env(k, v string) string {
	if x := os.Getenv(k); x != "" {
		return x
	}
	if name, ok := strings.CutPrefix(k, "DUNE_"); ok {
		if x := os.Getenv("VULNFEED_" + name); x != "" {
			return x
		}
	}
	return v
}

func envInt(k string, v int) int {
	if x := env(k, ""); x != "" {
		if n, err := strconv.Atoi(x); err == nil && n > 0 {
			return n
		}
		log.Printf("ignoring invalid %s=%q", k, x)
	}
	return v
}

// serve runs the web server and the scheduler until SIGINT/SIGTERM or a server
// error, then shuts both down. It returns the process exit code.
func serve(d *sql.DB) int {
	st := store.Store{DB: d}
	// Runs still marked running were cut off by a hard kill of the previous
	// server; mark them interrupted so the scheduler re-runs them at once.
	if _, err := d.Exec(`UPDATE source_runs SET status='interrupted', finished_at=? WHERE status='running'`, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		log.Printf("mark interrupted runs: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	schedulerDone := make(chan struct{})
	go func() {
		defer close(schedulerDone)
		collector := newCollector(st)
		have := map[string]bool{}
		for _, src := range collector.Sources {
			have[src.Name()] = true
		}
		var cadences []schedule.Source
		for _, f := range schedule.Frequencies {
			if have[f.Name] {
				cadences = append(cadences, f)
			}
		}
		s := schedule.Scheduler{
			Sources: cadences,
			Runner:  collector,
			History: schedule.DBHistory(d),
			OnError: func(name string, err error) { log.Printf("collect %s: %v", name, err) },
		}
		if err := s.Run(ctx); err != nil {
			log.Printf("scheduler: %v", err)
		}
	}()

	pruneDone := make(chan struct{})
	go func() {
		defer close(pruneDone)
		pruneDaily(ctx, st)
	}()

	listen := env("DUNE_LISTEN", "127.0.0.1:8080")
	baseURL := strings.TrimRight(env("DUNE_BASE_URL", "http://"+listen), "/")
	accounts := account.Store{DB: d}
	notifier := &notify.Notifier{DB: d, Accounts: accounts, HTTP: netguard.Client(), BaseURL: baseURL}
	notifyDone := make(chan struct{})
	go func() {
		defer close(notifyDone)
		notifier.Run(ctx, time.Minute)
	}()
	// Pages read through a separate read-only pool so a long collector
	// transaction on the single write connection never stalls the site.
	readStore := st
	if reader, err := db.OpenReader(env("DUNE_DB", "dune.db"), envInt("DUNE_READ_CONNS", 8)); err != nil {
		log.Printf("read-only pool unavailable, sharing the writer: %v", err)
	} else {
		defer reader.Close()
		readStore = store.Store{DB: reader}
	}
	if n, err := accounts.ActiveAdmins(ctx); err == nil && n == 0 {
		log.Print("no admin account yet: run `dune user add NAME --admin` and sign in with the one-time password it prints")
	}
	site := web.Server{
		Store: readStore, BaseURL: baseURL, ClientIPHeader: env("DUNE_CLIENT_IP_HEADER", ""),
		LoginLimit: ratelimit.Every(30, 15*time.Minute), // per IP; accounts also lock after 10 wrong passwords
		LoginTotal: ratelimit.Every(600, 15*time.Minute),
		TestLimit:  ratelimit.Every(5, 10*time.Minute),
		Accounts:   account.Store{DB: d, Read: readStore.DB}, Notifier: notifier,
		Overview: &web.OverviewCache{},
	}
	warmDone := make(chan struct{})
	go func() {
		defer close(warmDone)
		site.KeepWarm(ctx)
	}()
	code := serveHTTP(ctx, listen, site.Handler())
	stop() // cancels the scheduler, the notifier and any running collection
	<-schedulerDone
	<-notifyDone
	<-pruneDone
	<-warmDone
	return code
}

// serveHTTP serves h until ctx is done or the listener fails, and returns the
// process exit code.
func serveHTTP(ctx context.Context, listen string, h http.Handler) int {
	srv := &http.Server{
		Addr:              listen,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe() }()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("http shutdown: %v", err)
			_ = srv.Close()
		}
		cancel()
		<-serveErr // ListenAndServe returns ErrServerClosed after Shutdown
	case err := <-serveErr:
		log.Printf("http server: %v", err)
		return 1
	}
	return 0
}

// serveDemo shows sample data from a temporary database. Nothing is collected
// or sent, and only this computer can open it: the password is public.
func serveDemo() int {
	listen := env("DUNE_LISTEN", "127.0.0.1:8080")
	host, _, err := net.SplitHostPort(listen)
	if ip := net.ParseIP(host); err != nil || host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		log.Print("the demo only listens on this computer: set DUNE_LISTEN to 127.0.0.1:PORT")
		return 1
	}
	dir, err := os.MkdirTemp("", "dune-demo-*")
	if err != nil {
		log.Print(err)
		return 1
	}
	defer os.RemoveAll(dir)
	d, err := db.Open(filepath.Join(dir, "demo.db"))
	if err != nil {
		log.Print(err)
		return 1
	}
	defer d.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err = demo.Load(ctx, d); err != nil {
		log.Print(err)
		return 1
	}
	started := time.Now()
	accounts := account.Store{DB: d}
	site := web.Server{
		Store: store.Store{DB: d}, BaseURL: "http://" + listen, Accounts: accounts,
		Notifier: &notify.Notifier{DB: d, Accounts: accounts, HTTP: demo.HTTP, BaseURL: "http://" + listen},
		Overview: &web.OverviewCache{},
		Now:      func() time.Time { return demo.Now.Add(time.Since(started)) },
	}
	fmt.Printf("Demo with sample data from %s\n\n  http://%s\n  user      %s\n  password  %s\n\nCtrl+C stops it and deletes its data.\n",
		demo.Now.Format("2 January 2006"), listen, demo.Username, demo.Password)
	return serveHTTP(ctx, listen, site.Handler())
}

// pruneDaily drops expired working data shortly after the start, then daily.
func pruneDaily(ctx context.Context, st store.Store) {
	for wait := time.Minute; ; wait = 24 * time.Hour {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		n, err := st.Prune(ctx, time.Now())
		if err != nil && ctx.Err() == nil {
			log.Printf("prune: %v", err)
		} else if n > 0 {
			log.Printf("prune: removed %d expired rows", n)
		}
	}
}

// retitle recomputes description-derived titles after a change to the title rule.
func retitle(d *sql.DB) (int, error) {
	rows, err := d.Query(`SELECT id,title,description FROM cves WHERE description<>''`)
	if err != nil {
		return 0, err
	}
	type upd struct{ id, title string }
	var todo []upd
	for rows.Next() {
		var id, title, desc string
		if err = rows.Scan(&id, &title, &desc); err != nil {
			rows.Close()
			return 0, err
		}
		if t := nvd.Retitle(title, desc); t != title {
			todo = append(todo, upd{id, t})
		}
	}
	rows.Close()
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	for _, u := range todo {
		if _, err = tx.Exec(`UPDATE cves SET title=? WHERE id=?`, u.title, u.id); err != nil {
			return 0, err
		}
	}
	return len(todo), tx.Commit()
}

// userCmd manages accounts from the shell; it is how the first admin is made.
// One-time passwords are printed to stdout once and must be changed at
// first sign-in.
func userCmd(acc account.Store, args []string) int {
	usage := func() int {
		fmt.Fprintln(os.Stderr, "usage: dune user add NAME [--admin] | reset NAME | disable NAME | enable NAME | delete NAME | list")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	ctx := context.Background()
	if args[0] == "list" {
		users, err := acc.ListUsers(ctx)
		if err != nil {
			log.Print(err)
			return 1
		}
		for _, u := range users {
			state := "active"
			switch {
			case u.Disabled:
				state = "disabled"
			case u.Locked:
				state = "locked"
			case u.MustChange:
				state = "must-change-password"
			}
			fmt.Printf("%-24s %-6s %-22s last sign-in %s\n", u.Username, u.Role, state, u.LastLogin)
		}
		return 0
	}
	if len(args) < 2 {
		return usage()
	}
	name := args[1]
	var pw string
	var err error
	switch args[0] {
	case "add":
		role := "user"
		if len(args) > 2 && args[2] == "--admin" {
			role = "admin"
		}
		pw, err = acc.CreateUser(ctx, name, role)
	case "reset":
		pw, err = acc.ResetPassword(ctx, name)
	case "disable":
		err = acc.SetDisabled(ctx, name, true)
	case "enable":
		err = acc.SetDisabled(ctx, name, false)
	case "delete":
		var n int
		if n, err = acc.DeleteUser(ctx, name); err == nil {
			fmt.Printf("deleted %s and %d alert(s)\n", strings.ToLower(name), n)
			return 0
		}
	default:
		return usage()
	}
	if err != nil {
		log.Print(err)
		return 1
	}
	if pw != "" {
		fmt.Printf("one-time password for %s: %s\n(must be changed at first sign-in)\n", strings.ToLower(name), pw)
	} else {
		fmt.Println("ok")
	}
	return 0
}
