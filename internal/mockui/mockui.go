package mockui

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/page"
	"github.com/singpass/mockpass/internal/requestlog"
	"github.com/singpass/mockpass/internal/scenario"
	"github.com/singpass/mockpass/internal/startup"
)

const newItem = "new"

type Options struct {
	ConfigPath string
	Store      *config.Store
	Release    *startup.ReleaseCheck
	Requests   *requestlog.Log
	Scenarios  *scenario.Switches
}

type Handler struct {
	options Options
}

type Banners struct {
	ConfigError string
	Update      *startup.Release
}

type listHeader struct {
	Banners
	Saved bool
}

type option struct {
	Value    string
	Label    string
	Selected bool
}

type editor[T any] struct {
	section  string
	listPath string
	listPage string
	formPage string
	list     func(cfg *config.Config, header listHeader) any
	items    func(*config.Config) *[]T
	blank    func(*config.Config) T
	fromForm func(form formValues, original T) (T, []string)
	render   func(form itemForm, item T) any
	labels   map[string]string
}

type itemForm struct {
	Banners
	Action   string
	Version  string
	New      bool
	Problems []string
	Posted   formValues
}

type formValues map[string][]string

func (form formValues) get(key string) string {
	if values := form[key]; len(values) > 0 {
		return values[0]
	}
	return ""
}

func New(options Options) *Handler {
	return &Handler{options: options}
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /_mock/{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, appsEditor.listPath, http.StatusSeeOther)
	})
	registerEditor(mux, h, appsEditor)
	registerEditor(mux, h, usersEditor)
	mux.HandleFunc("GET /_mock/requests", h.showRequests)
	mux.HandleFunc("GET "+scenariosPath, h.showScenarios)
	mux.Handle("POST "+scenariosPath, http.NewCrossOriginProtection().Handler(http.HandlerFunc(h.saveScenarios)))
}

func registerEditor[T any](mux *http.ServeMux, h *Handler, items editor[T]) {
	mux.HandleFunc("GET "+items.listPath, func(w http.ResponseWriter, r *http.Request) {
		if cfg, _, ok := h.read(w); ok {
			header := listHeader{Banners: h.banners(), Saved: r.URL.Query().Has("saved")}
			if header.Saved {
				// saved file passed validation; store lags until watcher reloads
				header.ConfigError = ""
			}
			page.Render(w, http.StatusOK, items.listPage, items.list(cfg, header))
		}
	})
	mux.HandleFunc("GET "+items.listPath+"/{index}", func(w http.ResponseWriter, r *http.Request) { showItem(w, r, h, items) })
	save := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { saveItem(w, r, h, items) })
	mux.Handle("POST "+items.listPath+"/{index}", http.NewCrossOriginProtection().Handler(save))
}

func showItem[T any](w http.ResponseWriter, r *http.Request, h *Handler, items editor[T]) {
	cfg, version, ok := h.read(w)
	if !ok {
		return
	}
	index, found := itemIndex(r.PathValue("index"), len(*items.items(cfg)))
	if !found {
		http.NotFound(w, r)
		return
	}
	renderItem(w, http.StatusOK, items, cfg, index, itemForm{Banners: h.banners(), Action: r.URL.Path, Version: version})
}

func saveItem[T any](w http.ResponseWriter, r *http.Request, h *Handler, items editor[T]) {
	cfg, version, ok := h.read(w)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("version") != version {
		renderConflict(w, items.listPath)
		return
	}
	list := items.items(cfg)
	index, found := itemIndex(r.PathValue("index"), len(*list))
	if !found {
		http.NotFound(w, r)
		return
	}
	form := itemForm{
		Banners: h.banners(), Action: r.URL.Path, Version: r.PostForm.Get("version"), New: index == len(*list), Posted: formValues(r.PostForm),
	}
	edited, problems := items.fromForm(form.Posted, itemAt(items, cfg, index))
	before := config.EditIssues(cfg)
	if form.New {
		*list = append(*list, edited)
	} else {
		(*list)[index] = edited
	}
	if len(problems) == 0 {
		problems = issueMessages(config.EditIssues(cfg), before, items.section, index, items.labels)
	}
	if len(problems) == 0 {
		_, err := config.Save(h.options.ConfigPath, form.Version, cfg)
		switch {
		case err == nil:
			http.Redirect(w, r, items.listPath+"?saved", http.StatusSeeOther)
			return
		case errors.Is(err, config.ErrConflict):
			renderConflict(w, items.listPath)
			return
		default:
			problems = []string{err.Error()}
		}
	}
	form.Problems = problems
	page.Render(w, http.StatusUnprocessableEntity, items.formPage, items.render(form, edited))
}

// file is source of truth: never merge a stale form, make the user reopen it
func renderConflict(w http.ResponseWriter, listPath string) {
	page.Render(w, http.StatusConflict, "error", page.ErrorPage{
		Error:  "conflict",
		Detail: "[mock] Your change was not saved: " + config.ErrConflict.Error(),
		Reload: listPath,
	})
}

func renderItem[T any](w http.ResponseWriter, status int, items editor[T], cfg *config.Config, index int, form itemForm) {
	form.New = index == len(*items.items(cfg))
	page.Render(w, status, items.formPage, items.render(form, itemAt(items, cfg, index)))
}

func itemAt[T any](items editor[T], cfg *config.Config, index int) T {
	if list := *items.items(cfg); index < len(list) {
		return list[index]
	}
	return items.blank(cfg)
}

func (h *Handler) read(w http.ResponseWriter) (*config.Config, string, bool) {
	cfg, version, err := config.ReadForEdit(h.options.ConfigPath)
	if err != nil {
		page.Render(w, http.StatusInternalServerError, "error", page.ErrorPage{
			Error:  "server_error",
			Detail: "[mock] Cannot open the mockpass config file for editing. Fix it by hand and reload:\n" + err.Error(),
		})
		return nil, "", false
	}
	return cfg, version, true
}

func (h *Handler) banners() Banners {
	banners := Banners{Update: h.options.Release.Newer()}
	if _, err := h.options.Store.Current(); err != nil {
		banners.ConfigError = err.Error()
	}
	return banners
}

func itemIndex(raw string, count int) (int, bool) {
	if raw == newItem {
		return count, true
	}
	index, err := strconv.Atoi(raw)
	return index, err == nil && index >= 0 && index < count
}

// issues new since the edit come from this item, even when Validate flags the other side of a duplicate
func issueMessages(issues, before []config.Issue, section string, index int, labels map[string]string) []string {
	messages := make([]string, 0, len(issues))
	for _, issue := range issues {
		ours := issue.Index == index || !slices.Contains(before, issue)
		if label, known := labels[issue.Field]; known && issue.Section == section && ours {
			messages = append(messages, fmt.Sprintf("%s: %s", label, issue.Message))
		} else {
			messages = append(messages, fmt.Sprintf("Elsewhere in the config file, %s: %s", issue.Location(), issue.Message))
		}
	}
	return messages
}

func lines(text string) []string {
	var values []string
	for line := range strings.Lines(text) {
		if value := strings.TrimSpace(line); value != "" {
			values = append(values, value)
		}
	}
	return values
}

func options[T any](values []T, label func(T) string, selected func(T) bool) []option {
	result := make([]option, len(values))
	for i, value := range values {
		result[i] = option{Value: fmt.Sprint(value), Label: label(value), Selected: selected(value)}
	}
	return result
}
