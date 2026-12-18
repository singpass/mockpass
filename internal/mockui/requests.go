package mockui

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/singpass/mockpass/internal/page"
	"github.com/singpass/mockpass/internal/requestlog"
)

type requestsPage struct {
	Banners
	Capacity int
	Requests []loggedRequest
}

type loggedRequest struct {
	Time            string
	Duration        string
	Method          string
	Target          string
	Status          int
	RequestHeaders  string
	RequestBody     string
	ResponseHeaders string
	ResponseBody    string
}

func (h *Handler) showRequests(w http.ResponseWriter, _ *http.Request) {
	entries := h.options.Requests.Newest()
	requests := make([]loggedRequest, len(entries))
	for i, entry := range entries {
		target := entry.Path
		if entry.Query != "" {
			target += "?" + entry.Query
		}
		requests[i] = loggedRequest{
			Time:            entry.Time.Format(time.TimeOnly),
			Duration:        entry.Duration.Round(time.Millisecond).String(),
			Method:          entry.Method,
			Target:          target,
			Status:          entry.Status,
			RequestHeaders:  headerLines(entry.RequestHeaders),
			RequestBody:     entry.RequestBody,
			ResponseHeaders: headerLines(entry.ResponseHeaders),
			ResponseBody:    entry.ResponseBody,
		}
	}
	page.Render(w, http.StatusOK, "requests", requestsPage{Banners: h.banners(), Capacity: requestlog.Capacity, Requests: requests})
}

func headerLines(headers http.Header) string {
	var lines []string
	for name, values := range headers {
		for _, value := range values {
			lines = append(lines, name+": "+value)
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}
