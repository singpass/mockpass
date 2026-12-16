package requestlog

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	Capacity     = 200
	maxBodyBytes = 8 << 10
	loggedPrefix = "/fapi/"
)

var loggedPaths = []string{"/.well-known/keys"}

type Entry struct {
	Time            time.Time
	Duration        time.Duration
	Method          string
	Path            string
	Query           string
	RequestHeaders  http.Header
	RequestBody     string
	Status          int
	ResponseHeaders http.Header
	ResponseBody    string
}

type Log struct {
	mu      sync.Mutex
	entries []Entry
	next    int
}

func New() *Log {
	return &Log{entries: make([]Entry, 0, Capacity)}
}

func (log *Log) add(entry Entry) {
	log.mu.Lock()
	defer log.mu.Unlock()
	if len(log.entries) < Capacity {
		log.entries = append(log.entries, entry)
		return
	}
	log.entries[log.next] = entry
	log.next = (log.next + 1) % Capacity
}

func (log *Log) Newest() []Entry {
	log.mu.Lock()
	defer log.mu.Unlock()
	newest := slices.Concat(log.entries[log.next:], log.entries[:log.next])
	slices.Reverse(newest)
	return newest
}

func (log *Log) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, loggedPrefix) && !slices.Contains(loggedPaths, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		started := time.Now()
		requestBody := peekBody(r)
		recorder := &responseRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(recorder, r)
		log.add(Entry{
			Time:            started,
			Duration:        time.Since(started),
			Method:          r.Method,
			Path:            r.URL.Path,
			Query:           r.URL.RawQuery,
			RequestHeaders:  r.Header.Clone(),
			RequestBody:     bodyText(r.Header.Get("Content-Type"), requestBody),
			Status:          recorder.status,
			ResponseHeaders: recorder.Header().Clone(),
			ResponseBody:    bodyText(recorder.Header().Get("Content-Type"), recorder.body.Bytes()),
		})
	})
}

func peekBody(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	peeked, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(peeked), r.Body), r.Body}
	return peeked
}

type responseRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	body        bytes.Buffer
}

func (recorder *responseRecorder) WriteHeader(status int) {
	if !recorder.wroteHeader {
		recorder.status, recorder.wroteHeader = status, true
	}
	recorder.ResponseWriter.WriteHeader(status)
}

func (recorder *responseRecorder) Write(data []byte) (int, error) {
	recorder.wroteHeader = true
	if room := maxBodyBytes - recorder.body.Len(); room > 0 {
		recorder.body.Write(data[:min(room, len(data))])
	}
	return recorder.ResponseWriter.Write(data)
}

func bodyText(contentType string, body []byte) string {
	if mediaType, _, _ := mime.ParseMediaType(contentType); mediaType == "text/html" {
		return "(HTML page)"
	}
	return string(body)
}
