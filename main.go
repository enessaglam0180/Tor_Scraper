package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

type scanResult struct {
	URL        string    `json:"url"`
	OK         bool      `json:"ok"`
	StatusCode int       `json:"status_code"`
	Bytes      int64     `json:"bytes"`
	SavedPath  string    `json:"saved_path"`
	Error      string    `json:"error"`
	ElapsedMS  int64     `json:"elapsed_ms"`
	Timestamp  time.Time `json:"timestamp"`
}

type torIPResp struct {
	IsTor bool   `json:"IsTor"`
	IP    string `json:"IP"`
}

func main() {
	targetsPath := flag.String("targets", "targets.yaml", "Targets file path (one URL per line; YAML-like lists supported)")
	outDir := flag.String("out", "outputs", "Directory to save fetched HTML")
	logFile := flag.String("log", "scan_report.log", "Path to summary log file (JSONL)")
	torSocks := flag.String("tor", envOr("TOR_SOCKS", "127.0.0.1:9050"), "Tor SOCKS5 address, e.g. 127.0.0.1:9050 or 127.0.0.1:9150")
	concurrency := flag.Int("concurrency", 5, "Number of concurrent workers")
	timeout := flag.Duration("timeout", 60*time.Second, "Per-request timeout")
	retries := flag.Int("retries", 1, "Number of retries per URL on failure")
	ua := flag.String("ua", "TorScraper/1.0 (+https://example.local)", "User-Agent string")
	verifyIP := flag.Bool("verify-ip", true, "Verify Tor IP via check.torproject.org before scanning")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatalf("create out dir: %v", err)
	}

	logFH, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fatalf("open log file: %v", err)
	}
	defer logFH.Close()

	targets, err := loadTargets(*targetsPath)
	if err != nil {
		fatalf("load targets: %v", err)
	}
	if len(targets) == 0 {
		fatalf("no targets found in %s", *targetsPath)
	}

	client, err := buildTorClient(*torSocks, *timeout)
	if err != nil {
		fatalf("build tor client: %v", err)
	}

	if *verifyIP {
		if err := checkTorIP(client); err != nil {
			fmt.Printf("[WARN] Tor IP check failed: %v\n", err)
		} else {
			fmt.Println("[INFO] Tor IP verification succeeded")
		}
	}

	fmt.Printf("[INFO] Loaded %d targets, starting scan with concurrency=%d, timeout=%s, retries=%d\n", len(targets), *concurrency, timeout.String(), *retries)

	jobs := make(chan string)
	results := make(chan scanResult)
	var wg sync.WaitGroup

	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for u := range jobs {
				res := fetchOnceWithRetries(client, u, *ua, *outDir, *timeout, *retries)
				results <- res
			}
		}(i)
	}

	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		enc := json.NewEncoder(logFH)
		for r := range results {
			line := fmt.Sprintf("[INFO] Scanning: %s -> ", r.URL)
			if r.OK {
				line += fmt.Sprintf("SUCCESS [status=%d bytes=%d saved=%s]", r.StatusCode, r.Bytes, r.SavedPath)
			} else {
				line = strings.ReplaceAll(line, "[INFO]", "[ERR]")
				line += fmt.Sprintf("FAIL [%s]", r.Error)
			}
			fmt.Println(line)
			_ = enc.Encode(r)
		}
	}()

	go func() {
		for _, u := range targets {
			jobs <- u
		}
		close(jobs)
	}()

	wg.Wait()
	close(results)
	writerWG.Wait()

	fmt.Println("[INFO] Scan complete")
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[FATAL] "+format+"\n", args...)
	os.Exit(1)
}

func envOr(k, def string) string {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	return v
}

func loadTargets(path string) ([]string, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()

	s := bufio.NewScanner(fh)
	var out []string
	for s.Scan() {
		line := s.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "-") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
		}
		line = strings.Trim(line, "\"'")
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
			if strings.Contains(line, ".onion") {
				line = "http://" + line
			}
		}
		u, err := url.Parse(line)
		if err != nil || u.Host == "" {
			continue
		}
		out = append(out, u.String())
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	return dedupe(out), nil
}

func dedupe(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func buildTorClient(socksAddr string, timeout time.Duration) (*http.Client, error) {
	baseDialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	d, err := proxy.SOCKS5("tcp", socksAddr, nil, baseDialer)
	if err != nil {
		return nil, err
	}
	dialCtx := func(ctx context.Context, network, address string) (net.Conn, error) {
		if cd, ok := d.(proxy.ContextDialer); ok {
			return cd.DialContext(ctx, network, address)
		}
		return d.Dial(network, address)
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialCtx,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   45 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

func checkTorIP(client *http.Client) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://check.torproject.org/api/ip", nil)
	req.Header.Set("User-Agent", "TorScraper-IPCheck/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ip check status %d", resp.StatusCode)
	}
	var r torIPResp
	dec := json.NewDecoder(resp.Body)
	if err := dec.Decode(&r); err != nil {
		return err
	}
	if !r.IsTor {
		return errors.New("endpoint reports traffic is not via Tor")
	}
	fmt.Printf("[INFO] Tor IP: %s\n", r.IP)
	return nil
}

func fetchOnceWithRetries(client *http.Client, rawURL, ua, outDir string, timeout time.Duration, retries int) scanResult {
	attempts := retries + 1
	var lastErr error
	start := time.Now()
	for i := 0; i < attempts; i++ {
		res := fetchOnce(client, rawURL, ua, outDir, timeout)
		if res.OK {
			res.ElapsedMS = time.Since(start).Milliseconds()
			return res
		}
		lastErr = errors.New(res.Error)
		time.Sleep(backoff(i))
	}
	return scanResult{URL: rawURL, OK: false, Error: lastErr.Error(), Timestamp: time.Now(), ElapsedMS: time.Since(start).Milliseconds()}
}

func backoff(i int) time.Duration {
	if i == 0 {
		return 0
	}
	return time.Duration(500*i) * time.Millisecond
}

func fetchOnce(client *http.Client, rawURL, ua, outDir string, timeout time.Duration) scanResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fail(rawURL, 0, 0, "build request: "+err.Error())
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return fail(rawURL, 0, 0, err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fail(rawURL, resp.StatusCode, 0, fmt.Sprintf("status %d", resp.StatusCode))
	}
	fn := outputFileName(rawURL)
	savePath := filepath.Join(outDir, fn)
	fh, err := os.Create(savePath)
	if err != nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fail(rawURL, resp.StatusCode, 0, "create file: "+err.Error())
	}
	defer fh.Close()
	n, err := io.Copy(fh, resp.Body)
	if err != nil {
		return fail(rawURL, resp.StatusCode, n, "write file: "+err.Error())
	}
	return scanResult{URL: rawURL, OK: true, StatusCode: resp.StatusCode, Bytes: n, SavedPath: savePath, Timestamp: time.Now()}
}

func fail(u string, code int, n int64, msg string) scanResult {
	return scanResult{URL: u, OK: false, StatusCode: code, Bytes: n, Error: msg, Timestamp: time.Now()}
}

var fnameSan = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func outputFileName(rawURL string) string {
	u, err := url.Parse(rawURL)
	base := "site"
	if err == nil {
		base = u.Hostname()
		if base == "" {
			base = strings.Trim(u.Host, "[]")
		}
	}
	if base == "" {
		base = "site"
	}
	base = strings.Trim(fnameSan.ReplaceAllString(base, "_"), "_")
	ts := time.Now().UTC().Format("20060102_150405")
	return fmt.Sprintf("%s__%s.html", ts, base)
}
