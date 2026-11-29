package epssdb

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"vulman/internal/apperror"
)

const feedURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
const maxCompressed = 128 << 20
const maxExpanded = 512 << 20
const maxRows = 2000000

type Stats struct {
	Path          string            `json:"path"`
	Bytes         int64             `json:"bytes"`
	Records       int               `json:"records"`
	Initialized   bool              `json:"initialized"`
	ScoreDate     string            `json:"score_date"`
	Model         string            `json:"model"`
	CheckedAt     time.Time         `json:"checked_at"`
	Revision      uint64            `json:"revision"`
	Running       bool              `json:"running"`
	Resumable     bool              `json:"resumable"`
	Phase         string            `json:"phase"`
	Imported      int               `json:"imported"`
	ImportTotal   int               `json:"import_total"`
	Downloaded    int64             `json:"downloaded"`
	DownloadTotal int64             `json:"download_total"`
	ErrorMessage  *apperror.Message `json:"error_message,omitempty"`
}

type Updater struct {
	store             *Store
	HTTP              *http.Client
	endpoint          string
	minimum           int
	mu                sync.Mutex
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	closed            bool
	phase             string
	last              error
	downloaded, total int64
}

func NewUpdater(s *Store) *Updater {
	return &Updater{store: s, endpoint: feedURL, minimum: 100000, HTTP: &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Host != "epss.empiricalsecurity.com" || !strings.HasPrefix(req.URL.Path, "/epss_scores-") {
			return failure("redirect")
		}
		return nil
	}}}
}

func (u *Updater) Lookup(ids []string) (View, error) { return u.store.Lookup(ids) }

func (u *Updater) Stats() (Stats, error) {
	u.mu.Lock()
	st := Stats{Path: u.store.db.Path(), Running: u.cancel != nil, Phase: u.phase, ErrorMessage: apperror.Public(u.last), Downloaded: u.downloaded, DownloadTotal: u.total}
	u.mu.Unlock()
	m, err := u.store.meta()
	if err != nil {
		return st, err
	}
	st.Records = m.Count
	st.Initialized = m.Count > 0
	st.ScoreDate = m.Date
	st.Model = m.Model
	st.CheckedAt = m.CheckedAt
	st.Revision = m.Revision
	if m.Pending != nil {
		st.Resumable = true
		st.Imported = m.Pending.Offset
		if !st.Running && st.Phase != "failed" {
			st.Phase = "interrupted"
		}
	}
	if st.Phase == "" {
		if st.Initialized {
			st.Phase = "complete"
		} else {
			st.Phase = "idle"
		}
	}
	if info, err := u.store.root.Stat(Filename); err == nil {
		st.Bytes = info.Size()
	}
	return st, nil
}

func (u *Updater) Start(ctx context.Context, rebuild bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return failure("closed")
	}
	if u.cancel != nil {
		return failure("busy")
	}
	ctx, cancel := context.WithCancel(ctx)
	u.cancel = cancel
	u.last = nil
	u.phase = "downloading"
	u.downloaded, u.total = 0, 0
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		err := u.sync(ctx, rebuild)
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		u.mu.Lock()
		defer u.mu.Unlock()
		cancel()
		u.cancel = nil
		switch {
		case errors.Is(err, context.Canceled):
			u.phase = "interrupted"
		case err != nil:
			u.phase = "failed"
			u.last = err
		default:
			u.phase = "complete"
		}
	}()
	return nil
}

func (u *Updater) Stop() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.cancel != nil {
		u.cancel()
	}
}

func (u *Updater) Close() error {
	u.mu.Lock()
	u.closed = true
	if u.cancel != nil {
		u.cancel()
	}
	u.mu.Unlock()
	u.wg.Wait()
	return u.store.Close()
}

func (u *Updater) progress(phase string, n, total int64) {
	u.mu.Lock()
	u.phase = phase
	u.downloaded = n
	u.total = total
	u.mu.Unlock()
}

type counted struct {
	reader io.Reader
	n      int64
	update func(int64)
}

func (r *counted) Read(b []byte) (int, error) {
	n, err := r.reader.Read(b)
	r.n += int64(n)
	r.update(r.n)
	return n, err
}

func parseHeader(line string) (string, string, error) {
	var model, date string
	for _, part := range strings.Split(strings.TrimPrefix(strings.TrimSpace(line), "#"), ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok {
			continue
		}
		switch key {
		case "model_version":
			model = value
		case "score_date":
			for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05-0700", "2006-01-02"} {
				if stamp, err := time.Parse(layout, value); err == nil {
					date = stamp.UTC().Format("2006-01-02")
					break
				}
			}
		}
	}
	if !strings.HasPrefix(line, "#") || len(model) > 80 || model == "" || strings.IndexFunc(model, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-'
	}) >= 0 || date == "" {
		return "", "", failure("invalid_feed")
	}
	if date > time.Now().UTC().Add(24*time.Hour).Format("2006-01-02") {
		return "", "", failure("invalid_feed")
	}
	return date, model, nil
}

func (u *Updater) sync(ctx context.Context, rebuild bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.endpoint, nil)
	if err != nil {
		return failure("download")
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := u.HTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return failure("download")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxCompressed {
		return failure("download")
	}
	counter := &counted{reader: io.LimitReader(resp.Body, maxCompressed+1), update: func(n int64) { u.mu.Lock(); u.downloaded = n; u.mu.Unlock() }}
	u.progress("downloading", 0, resp.ContentLength)
	zipped, err := gzip.NewReader(counter)
	if err != nil {
		return failure("invalid_feed")
	}
	defer func() { _ = zipped.Close() }()
	expanded := &counted{reader: io.LimitReader(zipped, maxExpanded+1), update: func(int64) {}}
	input := bufio.NewReaderSize(expanded, 4096)
	rawHeader, err := input.ReadSlice('\n')
	line := string(rawHeader)
	if err != nil || len(line) > 2048 {
		return failure("invalid_feed")
	}
	date, model, err := parseHeader(strings.TrimSpace(line))
	if err != nil {
		return err
	}
	job, err := u.store.begin(date, model, rebuild)
	if err != nil {
		return err
	}
	offset := job.Offset
	reader := bufio.NewScanner(input)
	reader.Buffer(make([]byte, 256), 256)
	if !reader.Scan() || reader.Text() != "cve,epss,percentile" {
		return failure("invalid_feed")
	}
	u.mu.Lock()
	u.phase = "importing"
	u.mu.Unlock()
	var batch []Row
	var hash [32]byte
	rows := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !reader.Scan() {
			break
		}
		fields := strings.Split(reader.Text(), ",")
		if len(fields) != 3 {
			return failure("invalid_feed")
		}
		for i, value := range fields {
			if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				fields[i] = value[1 : len(value)-1]
			}
		}
		if rows >= maxRows || !cvePattern.MatchString(fields[0]) {
			return failure("invalid_feed")
		}
		p, e1 := strconv.ParseFloat(fields[1], 64)
		percentile, e2 := strconv.ParseFloat(fields[2], 64)
		if e1 != nil || e2 != nil || math.IsNaN(p) || math.IsNaN(percentile) || math.IsInf(p, 0) || math.IsInf(percentile, 0) || p < 0 || p > 1 || percentile < 0 || percentile > 1 {
			return failure("invalid_feed")
		}
		row := Row{CVE: fields[0], Probability: p, Percentile: percentile}
		encoded, _ := json.Marshal(row)
		hash = sha256.Sum256(append(hash[:], encoded...))
		rows++
		if rows <= offset {
			if rows == offset && hex.EncodeToString(hash[:]) != job.Digest {
				if err := u.store.discard(); err != nil {
					return err
				}
				return failure("feed_changed")
			}
			continue
		}
		batch = append(batch, row)
		if len(batch) == 512 {
			if err := u.store.batch(ctx, &job, batch, hex.EncodeToString(hash[:])); err != nil {
				return err
			}
			batch = nil
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if reader.Err() != nil {
		return failure("invalid_feed")
	}
	if counter.n > maxCompressed || expanded.n > maxExpanded || rows < offset || rows < u.minimum || resp.ContentLength >= 0 && counter.n != resp.ContentLength {
		return failure("invalid_feed")
	}
	if len(batch) > 0 {
		if err := u.store.batch(ctx, &job, batch, hex.EncodeToString(hash[:])); err != nil {
			return err
		}
	}
	u.mu.Lock()
	u.phase = "activating"
	u.mu.Unlock()
	return u.store.activate(ctx, job, rows)
}
