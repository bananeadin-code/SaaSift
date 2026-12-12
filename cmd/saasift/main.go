package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/bananeadin-code/saasift/internal/cloud"
	"github.com/bananeadin-code/saasift/internal/discovery"
	"github.com/bananeadin-code/saasift/internal/filter"
	"github.com/bananeadin-code/saasift/internal/findings"
	"github.com/bananeadin-code/saasift/internal/httpclient"
	"github.com/bananeadin-code/saasift/internal/jsrecon"
	"github.com/bananeadin-code/saasift/internal/output"
	"github.com/bananeadin-code/saasift/internal/scanner"
	"github.com/bananeadin-code/saasift/internal/wordlists"
)

var version = "dev"

func currentVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

const (
	exitOK          = 0
	exitError       = 1
	exitFindings    = 2
	exitInterrupted = 130
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func fail(stderr io.Writer, args ...any) int {
	fmt.Fprintln(stderr, append([]any{"Error:"}, args...)...)
	return exitError
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && output.IsTerminal(f)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("saasift", flag.ContinueOnError)
	fs.SetOutput(stderr)

	target := fs.String("u", "", "Target URL, e.g. http://localhost:8000")
	wordlist := fs.String("w", "", "Wordlist path, or - for stdin (default: built-in SaaS wordlist)")
	threads := fs.Int("t", 10, "Number of concurrent workers")
	timeout := fs.Duration("timeout", 10*time.Second, "Timeout per request, e.g. 5s, 500ms")
	retries := fs.Int("retries", 2, "Retries on network errors or timeouts")
	userAgent := fs.String("a", scanner.DefaultUserAgent, "User-Agent header")
	rate := fs.Int("rate", 0, "Max requests per second (0 = unlimited)")
	proxy := fs.String("proxy", "", "Proxy URL, e.g. http://127.0.0.1:8080")
	insecure := fs.Bool("k", false, "Skip TLS certificate verification")
	headers := headerFlags{}
	fs.Var(headers, "H", "Custom header 'Name: value' (repeatable)")
	calibrate := fs.Bool("calibrate", true, "Auto-detect soft-404 responses (disable with -calibrate=false)")
	verbose := fs.Bool("v", false, "Also show filtered results and the reason")
	filterCodes := intSet{404: true}
	fs.Var(filterCodes, "fc", "Hide these status codes, comma-separated")
	filterSizes := intSet{}
	fs.Var(filterSizes, "fs", "Hide these response sizes (bytes), comma-separated")
	filterWords := intSet{}
	fs.Var(filterWords, "fw", "Hide these word counts, comma-separated")
	outFile := fs.String("o", "", "Save results to a file: .json, .csv or .sarif")
	noColor := fs.Bool("no-color", false, "Disable colored output")
	discover := fs.Bool("discover", true, "Add paths from robots.txt and sitemap.xml (disable with -discover=false)")
	analyzeJS := fs.Bool("js", true, "Analyze the frontend JavaScript: source maps, endpoints, secrets (disable with -js=false)")
	cloudCheck := fs.Bool("cloud", false, "Check cloud storage referenced by the app (S3, GCS, Firebase): ONLY for assets you are authorized to test")
	var buckets stringList
	fs.Var(&buckets, "bucket", "Also check this bucket: name, s3://name or gs://name (repeatable)")
	apiBase := fs.String("api", "", "Also scan the API endpoints found in the JavaScript against this base URL, e.g. https://api.example.com")
	failOn := fs.String("fail-on", "", "Exit with code 2 if a finding has this severity or higher: low, medium, high, critical")
	showVersion := fs.Bool("version", false, "Print the version and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}

	if *showVersion {
		fmt.Fprintln(stdout, "saasift", currentVersion())
		return exitOK
	}

	if *target == "" {
		fmt.Fprintln(stderr, "Error: you must specify -u")
		fs.Usage()
		return exitError
	}
	if *threads < 1 {
		return fail(stderr, "-t must be at least 1")
	}
	if *retries < 0 {
		return fail(stderr, "-retries cannot be negative")
	}
	if *rate < 0 || *rate > 10000 {
		return fail(stderr, "-rate must be between 0 and 10000")
	}
	if *apiBase != "" && !*analyzeJS {
		return fail(stderr, "-api needs -js: the endpoints come from the JavaScript analysis")
	}
	threshold := findings.Critical + 1
	if *failOn != "" {
		sev, err := findings.Parse(*failOn)
		if err != nil || sev == findings.Info {
			return fail(stderr, "-fail-on must be low, medium, high or critical")
		}
		threshold = sev
	}

	client, err := httpclient.New(httpclient.Options{
		Threads:  *threads,
		Timeout:  *timeout,
		Proxy:    *proxy,
		Insecure: *insecure,
	})
	if err != nil {
		return fail(stderr, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// Diccionario
	var data []byte
	switch *wordlist {
	case "":
		data = []byte(wordlists.SaaS)
	case "-":
		data, err = io.ReadAll(stdin)
	default:
		data, err = os.ReadFile(*wordlist)
	}
	if err != nil {
		return fail(stderr, "could not read wordlist:", err)
	}
	paths := scanner.ParsePaths(data)

	// hallazgos encontrados antes del escaneo (security.txt, JavaScript, nube)
	var preResults []scanner.Result

	// Descubrimiento de robots.txt y sitemap.xml
	if *discover {
		found, err := discovery.Discover(ctx, client, *target, *userAgent)
		if err != nil {
			fmt.Fprintln(stderr, "Warning: discovery failed:", err)
		}
		fmt.Fprintf(stderr, "Discovered %d paths in robots.txt, %d directories in sitemaps (from %d URLs)\n",
			len(found.Robots), len(found.SitemapDirs), found.SitemapURLs)
		all := append(found.Robots, found.SitemapDirs...)
		paths = scanner.Unique(append(all, paths...))

		preResults = append(preResults, discovery.CheckSecurityTxt(ctx, client, *target, *userAgent))
	}

	// analisis del front
	var jsReport jsrecon.Report
	if *analyzeJS {
		jsReport, err = jsrecon.Analyze(ctx, client, *target, *userAgent)
		if err != nil {
			fmt.Fprintln(stderr, "Warning: JavaScript analysis failed:", err)
		}
		fmt.Fprintf(stderr, "Analyzed main page (%d inline scripts) and %d external scripts: %d findings, %d paths found\n",
			jsReport.InlineScripts, jsReport.Scripts, len(jsReport.Results), len(jsReport.Paths))
		paths = scanner.Unique(append(jsReport.Paths, paths...))
		preResults = append(preResults, jsReport.Results...)

		if *apiBase == "" && len(jsReport.APIEndpoints) > 0 {
			for _, h := range jsReport.Hosts {
				if strings.HasPrefix(h, "api.") {
					fmt.Fprintf(stderr, "Tip: the frontend calls %s; add -api https://%s to scan its %d API endpoints"+
						" (include the path prefix if the API uses one, e.g. /api)\n",
						h, h, len(jsReport.APIEndpoints))
					break
				}
			}
		}
	}

	// Nube

	if *cloudCheck || len(buckets) > 0 {
		var hosts []string
		if *cloudCheck {
			hosts = jsReport.Hosts
		}
		assets := cloud.Collect(hosts, buckets)
		preResults = append(preResults, cloud.NewChecker(client, *userAgent).CheckAll(ctx, assets)...)
		fmt.Fprintf(stderr, "Checked %d cloud storage assets\n", len(assets))
	}

	// Reporters
	colors := !*noColor && os.Getenv("NO_COLOR") == "" && isTerminal(stdout)
	reporters := output.Multi{output.NewConsole(stdout, colors)}

	if *outFile != "" {
		ext := filepath.Ext(*outFile)
		if ext != ".json" && ext != ".csv" && ext != ".sarif" {
			return fail(stderr, "-o must end in .json, .csv or .sarif")
		}
		f, err := os.Create(*outFile)
		if err != nil {
			return fail(stderr, "could not create output file:", err)
		}
		defer f.Close()

		switch ext {
		case ".json":
			reporters = append(reporters, output.NewJSON(f, *target))
		case ".sarif":
			reporters = append(reporters, output.NewSARIF(f, *target, currentVersion()))
		default:
			csvRep, err := output.NewCSV(f)
			if err != nil {
				return fail(stderr, err)
			}
			reporters = append(reporters, csvRep)
		}
	}

	// Escaneo
	userFilter := filter.Filter{
		Codes: filterCodes,
		Sizes: filterSizes,
		Words: filterWords,
	}

	var apiPaths []string
	if *apiBase != "" {
		apiPaths = jsReport.APIEndpoints
	}
	stats := output.Stats{Total: len(paths) + len(apiPaths), Start: time.Now()}
	progress := output.NewProgress(stderr, isTerminal(stderr))

	analyzed := map[string]bool{}
	for _, p := range jsReport.Analyzed {
		analyzed[p] = true
	}
	if *discover {
		for _, p := range discovery.SecurityTxtPaths {
			analyzed[p] = true
		}
	}

	for _, r := range preResults {
		stats.Found++
		stats.BySeverity[r.Severity]++
		if err := reporters.Report(r); err != nil {
			fmt.Fprintln(stderr, "Error writing results:", err)
		}
	}

	var throttled int64
	scan := func(baseURL string, list []string, skip map[string]bool, fullURLs bool) {
		s := scanner.New(scanner.Config{
			BaseURL:   baseURL,
			Threads:   *threads,
			Retries:   *retries,
			UserAgent: *userAgent,
			Headers:   http.Header(headers),
			Rate:      *rate,
			Calibrate: *calibrate,
		}, client)

		for r := range s.Run(ctx, strings.NewReader(strings.Join(list, "\n"))) {
			if r.Err != nil && errors.Is(r.Err, context.Canceled) {
				continue
			}
			stats.Processed++
			if fullURLs {
				r.Path = strings.TrimRight(baseURL, "/") + "/" + r.Path
			}

			switch {
			case r.Err != nil:
				stats.Errors++
				progress.Clear()
				fmt.Fprintln(stderr, "[ERR]", r.Path, r.Err)

			case userFilter.Match(r.Status, r.Size, r.Words),
				r.Filtered != "" && !*verbose,
				skip[r.Path]:
				stats.Filtered++

			default:
				if r.Filtered == "" {
					stats.Found++
					stats.BySeverity[r.Severity]++
				} else {
					stats.Filtered++
				}
				progress.Clear()
				if err := reporters.Report(r); err != nil {
					fmt.Fprintln(stderr, "Error writing results:", err)
				}
			}
			progress.Draw(stats, false)
		}
		throttled += s.Throttled()
	}

	scan(*target, paths, analyzed, false)
	if len(apiPaths) > 0 && ctx.Err() == nil {
		progress.Clear()
		fmt.Fprintf(stderr, "Scanning %d API endpoints found in the JavaScript against %s\n", len(apiPaths), *apiBase)
		scan(*apiBase, scanner.Unique(apiPaths), nil, true)
	}

	stats.Throttled = throttled
	progress.Clear()
	if err := reporters.Close(); err != nil {
		fmt.Fprintln(stderr, "Error saving results:", err)
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "Scan interrupted by user")
	}
	fmt.Fprintln(stderr, stats.Summary())
	if *outFile != "" {
		fmt.Fprintln(stderr, "Results saved to", *outFile)
	}

	// salidas

	if ctx.Err() != nil {
		return exitInterrupted
	}
	for sev := threshold; sev <= findings.Critical; sev++ {
		if stats.BySeverity[sev] > 0 {
			fmt.Fprintf(stderr, "Failing: found %s findings (-fail-on %s)\n", sev, *failOn)
			return exitFindings
		}
	}
	return exitOK
}
