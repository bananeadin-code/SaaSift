package scanner

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bananeadin-code/saasift/internal/findings"
	"github.com/bananeadin-code/saasift/internal/secrets"
)

const DefaultUserAgent = "SaaSift/0.1 (+https://github.com/bananeadin-code/saasift)"

type Config struct {
	BaseURL   string
	Threads   int
	Retries   int
	UserAgent string
	Headers   http.Header
	Rate      int
	Calibrate bool
}

type Result struct {
	Path        string
	Status      int
	Size        int
	Words       int
	Lines       int
	ContentType string
	Location    string
	Filtered    string
	Err         error
	Severity    findings.Severity
	WAF         string
	Secrets     []secrets.Match
	Source      string
	Details     []string
	Endpoints   []string
	retryAfter  string
	body        []byte
}

const maxBodySize = 512 * 1024

type Scanner struct {
	cfg       Config
	client    *http.Client
	limiter   <-chan time.Time
	cal       *calibration
	thr       *throttle
	throttled atomic.Int64
}

func New(cfg Config, client *http.Client) *Scanner {
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	return &Scanner{
		cfg:    cfg,
		client: client,
		cal:    newCalibration(),
		thr:    newThrottle(100 * time.Millisecond),
	}
}

func (s *Scanner) Throttled() int64 {
	return s.throttled.Load()
}

func (s *Scanner) Run(ctx context.Context, wordlist io.Reader) <-chan Result {
	paths := make(chan string)
	results := make(chan Result)

	var ticker *time.Ticker
	if s.cfg.Rate > 0 {
		ticker = time.NewTicker(time.Second / time.Duration(s.cfg.Rate))
		s.limiter = ticker.C
	}

	var wg sync.WaitGroup
	for i := 0; i < s.cfg.Threads; i++ {
		wg.Add(1)
		go s.worker(ctx, paths, results, &wg)
	}

	go func() {
		defer close(paths)
		sc := bufio.NewScanner(wordlist)
		for sc.Scan() {
			p, ok := parseLine(sc.Text())
			if !ok {
				continue
			}
			select {
			case paths <- p:
			case <-ctx.Done():
				return
			}
		}

		if err := sc.Err(); err != nil {
			select {
			case results <- Result{Err: fmt.Errorf("reading wordlist: %w", err)}:
			case <-ctx.Done():
			}
		}
	}()

	go func() {
		wg.Wait()
		if ticker != nil {
			ticker.Stop()
		}
		close(results)
	}()

	return results
}

func (s *Scanner) worker(ctx context.Context, paths <-chan string, results chan<- Result, wg *sync.WaitGroup) {
	defer wg.Done()
	for path := range paths {
		r, err := s.fetch(ctx, s.cfg.BaseURL+"/"+path)
		r.Path = path
		r.Err = err
		if err == nil {
			r.Filtered = s.classify(ctx, path, r)
			if r.Filtered == "" {
				s.analyze(&r)
			}
		}
		r.body = nil
		results <- r
	}
}

func (s *Scanner) classify(ctx context.Context, path string, r Result) string {
	if contentTypeMismatch(path, r) {
		return "content-type"
	}
	if s.cfg.Calibrate && s.isSoft404(ctx, path, r) {
		return "calibration"
	}
	return ""
}

func (s *Scanner) fetch(ctx context.Context, fullURL string) (Result, error) {
	for hits := 0; ; hits++ {
		r, err := s.checkWithRetry(ctx, fullURL)
		if err != nil {
			return r, err
		}
		if r.Status != http.StatusTooManyRequests {
			s.thr.ok()
			return r, nil
		}

		s.throttled.Add(1)
		if hits >= maxThrottleRetries {
			return r, nil
		}
		s.thr.hit(parseRetryAfter(r.retryAfter))
	}
}

func (s *Scanner) analyze(r *Result) {
	r.Severity = findings.PathSeverity(r.Path, r.Status)
	sev, details := disclosures(r.Status, r.body)
	r.Severity = max(r.Severity, sev)
	r.Details = append(r.Details, details...)
	r.Secrets = secrets.Scan(r.body)
	for _, m := range r.Secrets {
		r.Severity = max(r.Severity, m.Severity)
	}
}

func (s *Scanner) waitTurn(ctx context.Context) error {
	if err := s.thr.wait(ctx); err != nil {
		return err
	}
	if s.limiter == nil {
		return nil
	}
	select {
	case <-s.limiter:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Scanner) checkWithRetry(ctx context.Context, fullURL string) (Result, error) {
	backoff := 500 * time.Millisecond
	var lastErr error

	for attempt := 0; attempt <= s.cfg.Retries; attempt++ {
		if err := s.waitTurn(ctx); err != nil {
			return Result{}, err
		}

		r, err := s.checkURL(ctx, fullURL)
		if err == nil {
			return r, nil
		}
		lastErr = err

		if attempt == s.cfg.Retries || ctx.Err() != nil {
			break
		}

		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
		backoff *= 2
	}
	return Result{}, lastErr
}

func (s *Scanner) checkURL(ctx context.Context, fullURL string) (Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("User-Agent", s.cfg.UserAgent)
	for name, values := range s.cfg.Headers {
		for _, v := range values {
			req.Header.Set(name, v)
		}
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil {
		return Result{}, err
	}

	return Result{
		Status:      resp.StatusCode,
		Size:        len(body),
		Words:       len(bytes.Fields(body)),
		Lines:       countLines(body),
		ContentType: mediaType(resp.Header.Get("Content-Type")),
		Location:    resp.Header.Get("Location"),
		WAF:         detectWAF(resp.StatusCode, resp.Header, body),
		retryAfter:  resp.Header.Get("Retry-After"),
		body:        body,
	}, nil
}

func parseLine(line string) (path string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", false
	}
	return strings.TrimLeft(line, "/"), true
}

func ParsePaths(data []byte) []string {
	var paths []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if p, ok := parseLine(sc.Text()); ok {
			paths = append(paths, p)
		}
	}
	return Unique(paths)
}

func Unique(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := items[:0] // reutiliza el mismo espacio de memoria
	for _, it := range items {
		if !seen[it] {
			seen[it] = true
			out = append(out, it)
		}
	}
	return out
}

func countLines(body []byte) int {
	if len(body) == 0 {
		return 0
	}
	n := bytes.Count(body, []byte("\n"))
	if body[len(body)-1] != '\n' {
		n++
	}
	return n
}
