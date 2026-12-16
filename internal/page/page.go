package page

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
)

//go:embed templates/*.html
var files embed.FS

var pages = parsePages("error", "login", "consent", "apps", "app", "users", "user", "requests", "scenarios")

type ErrorPage struct {
	Error     string
	ErrorCode string
	RequestID string
	Detail    string
	Reload    string
}

type LoginPage struct {
	Action       string
	Session      string
	AppName      string
	Users        []LoginUser
	SelectedUser string
	Methods      []LoginMethod
	Problem      string
}

type ConsentPage struct {
	Action  string
	Session string
	AppName string
	Purpose string
	Scopes  []string
}

type LoginUser struct {
	UINFIN string
	Name   string
}

type LoginMethod struct {
	Label   string
	AMR     string
	Checked bool
}

func Render(w http.ResponseWriter, status int, name string, data any) {
	var body bytes.Buffer
	if err := pages[name].ExecuteTemplate(&body, "layout", data); err != nil {
		http.Error(w, "render "+name+": "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}

func parsePages(names ...string) map[string]*template.Template {
	layout := template.Must(template.ParseFS(files, "templates/layout.html", "templates/mock.html"))
	parsed := make(map[string]*template.Template, len(names))
	for _, name := range names {
		parsed[name] = template.Must(template.Must(layout.Clone()).ParseFS(files, "templates/"+name+".html"))
	}
	return parsed
}
