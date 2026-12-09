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
	"strings"
	"time"

	"github.com/bananeadin-code/saasift/internal/cloud"
	"github.com/bananeadin-code/saasift/internal/discovery"
	"github.com/bananeadin-code/saasift/internal/filter"
	"github.com/bananeadin-code/saasift/internal/httpclient"
	"github.com/bananeadin-code/saasift/internal/jsrecon"
	"github.com/bananeadin-code/saasift/internal/output"
	"github.com/bananeadin-code/saasift/internal/scanner"
	"github.com/bananeadin-code/saasift/internal/wordlists"
)

func fail(args ...any) {
	fmt.Fprintln(os.Stderr, append([]any{"Error:"}, args...)...)
	os.Exit(1)
}

func main() {
	target := flag.String("u", "", "Target URL, e.g. http://localhost:8000")
	wordlist := flag.String("w", "", "Wordlist path, or - for stdin (default: built-in SaaS wordlist)")
	threads := flag.Int("t", 10, "Number of concurrent workers")
	timeout := flag.Duration("timeout", 10*time.Second, "Timeout per request, e.g. 5s, 500ms")
	retries := flag.Int("retries", 2, "Retries on network errors or timeouts")
	userAgent := flag.String("a", scanner.DefaultUserAgent, "User-Agent header")
	rate := flag.Int("rate", 0, "Max requests per second (0 = unlimited)")
	proxy := flag.String("proxy", "", "Proxy URL, e.g. http://127.0.0.1:8080")
	insecure := flag.Bool("k", false, "Skip TLS certificate verification")
	headers := headerFlags{}
	flag.Var(headers, "H", "Custom header 'Name: value' (repeatable)")
	calibrate := flag.Bool("calibrate", true, "Auto-detect soft-404 responses (disable with -calibrate=false)")
	verbose := flag.Bool("v", false, "Also show filtered results and the reason")
	filterCodes := intSet{404: true}
	flag.Var(filterCodes, "fc", "Hide these status codes, comma-separated")
	filterSizes := intSet{}
	flag.Var(filterSizes, "fs", "Hide these response sizes (bytes), comma-separated")
	filterWords := intSet{}
	flag.Var(filterWords, "fw", "Hide these word counts, comma-separated")
	outFile := flag.String("o", "", "Save results to a file: .json or .csv")
	noColor := flag.Bool("no-color", false, "Disable colored output")
	discover := flag.Bool("discover", true, "Add paths from robots.txt and sitemap.xml (disable with -discover=false)")
	analyzeJS := flag.Bool("js", true, "Analyze the frontend JavaScript: source maps, endpoints, secrets (disable with -js=false)")
	cloudCheck := flag.Bool("cloud", false, "Check cloud storage referenced by the app (S3, GCS, Firebase): ONLY for assets you are authorized to test")
	var buckets stringList
	flag.Var(&buckets, "bucket", "Also check this bucket: name, s3://name or gs://name (repeatable)")
	flag.Parse()

	if *target == "" {
		fmt.Fprintln(os.Stderr, "Error: you must specify -u")
		flag.Usage()
		os.Exit(1)
	}
	if *threads < 1 {
		fail("-t must be at least 1")
	}
	if *retries < 0 {
		fail("-retries cannot be negative")
	}
	if *rate < 0 || *rate > 10000 {
		fail("-rate must be between 0 and 10000")
	}

	client, err := httpclient.New(httpclient.Options{
		Threads:  *threads,
		Timeout:  *timeout,
		Proxy:    *proxy,
		Insecure: *insecure,
	})
	if err != nil {
		fail(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var data []byte
	switch *wordlist {
	case "":
		data = []byte(wordlists.SaaS)
	case "-":
		data, err = io.ReadAll(os.Stdin)
	default:
		data, err = os.ReadFile(*wordlist)
	}
	if err != nil {
		fail("could not read wordlist:", err)
	}
	paths := scanner.ParsePaths(data)

	if *discover {
		found, err := discovery.Discover(ctx, client, *target, *userAgent)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Warning: discovery failed:", err)
		}
		fmt.Fprintf(os.Stderr, "Discovered %d paths in robots.txt, %d directories in sitemaps (from %d URLs)\n",
			len(found.Robots), len(found.SitemapDirs), found.SitemapURLs)

		all := append(found.Robots, found.SitemapDirs...)
		paths = scanner.Unique(append(all, paths...))
	}

	var jsReport jsrecon.Report
	if *analyzeJS {
		jsReport, err = jsrecon.Analyze(ctx, client, *target, *userAgent)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Warning: JavaScript analysis failed:", err)
		}
		fmt.Fprintf(os.Stderr, "Analyzed main page (%d inline scripts) and %d external scripts: %d findings, %d paths found\n",
			jsReport.InlineScripts, jsReport.Scripts, len(jsReport.Results), len(jsReport.Paths))

		paths = scanner.Unique(append(jsReport.Paths, paths...))
	}

	var cloudResults []scanner.Result
	if *cloudCheck || len(buckets) > 0 {
		var hosts []string
		if *cloudCheck {
			hosts = jsReport.Hosts
		}
		assets := cloud.Collect(hosts, buckets)
		cloudResults = cloud.NewChecker(client, *userAgent).CheckAll(ctx, assets)
		fmt.Fprintf(os.Stderr, "Checked %d cloud storage assets\n", len(assets))
	}

	colors := !*noColor && os.Getenv("NO_COLOR") == "" && output.IsTerminal(os.Stdout)
	reporters := output.Multi{output.NewConsole(os.Stdout, colors)}

	if *outFile != "" {
		ext := filepath.Ext(*outFile)
		if ext != ".json" && ext != ".csv" {
			fail("-o must end in .json or .csv")
		}
		f, err := os.Create(*outFile)
		if err != nil {
			fail("could not create output file:", err)
		}
		defer f.Close()

		if ext == ".json" {
			reporters = append(reporters, output.NewJSON(f, *target))
		} else {
			csvRep, err := output.NewCSV(f)
			if err != nil {
				fail(err)
			}
			reporters = append(reporters, csvRep)
		}
	}

	s := scanner.New(scanner.Config{
		BaseURL:   *target,
		Threads:   *threads,
		Retries:   *retries,
		UserAgent: *userAgent,
		Headers:   http.Header(headers),
		Rate:      *rate,
		Calibrate: *calibrate,
	}, client)

	userFilter := filter.Filter{
		Codes: filterCodes,
		Sizes: filterSizes,
		Words: filterWords,
	}

	stats := output.Stats{Total: len(paths), Start: time.Now()}
	progress := output.NewProgress(os.Stderr, output.IsTerminal(os.Stderr))

	for _, r := range append(jsReport.Results, cloudResults...) {
		stats.Found++
		stats.BySeverity[r.Severity]++
		if err := reporters.Report(r); err != nil {
			fmt.Fprintln(os.Stderr, "Error writing results:", err)
		}
	}

	for r := range s.Run(ctx, strings.NewReader(strings.Join(paths, "\n"))) {
		if r.Err != nil && errors.Is(r.Err, context.Canceled) {
			continue
		}
		stats.Processed++

		switch {
		case r.Err != nil:
			stats.Errors++
			progress.Clear()
			fmt.Fprintln(os.Stderr, "[ERR]", r.Path, r.Err)

		case userFilter.Match(r.Status, r.Size, r.Words),
			r.Filtered != "" && !*verbose:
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
				fmt.Fprintln(os.Stderr, "Error writing results:", err)
			}
		}
		progress.Draw(stats, false)
	}

	stats.Throttled = s.Throttled()
	progress.Clear()
	if err := reporters.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "Error saving results:", err)
	}
	if ctx.Err() != nil {
		fmt.Fprintln(os.Stderr, "Scan interrupted by user")
	}
	fmt.Fprintln(os.Stderr, stats.Summary())
	if *outFile != "" {
		fmt.Fprintln(os.Stderr, "Results saved to", *outFile)
	}
}
