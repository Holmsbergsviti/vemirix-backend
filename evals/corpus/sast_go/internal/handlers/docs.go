package handlers

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"strconv"
)

const uploadDir = "/srv/uploads"

type Server struct {
	DB *sql.DB
}

var billingClient = &http.Client{
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
}

func (s *Server) Search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	rows, err := s.DB.Query(fmt.Sprintf("SELECT id, title FROM docs WHERE title = '%s'", q))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
}

func (s *Server) ByOwner(w http.ResponseWriter, r *http.Request) {
	owner := r.URL.Query().Get("owner")
	rows, err := s.DB.Query("SELECT id, title FROM docs WHERE owner_id = $1", owner)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
}

func (s *Server) Page(w http.ResponseWriter, r *http.Request) {
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil {
		page = 1
	}
	rows, err := s.DB.Query(fmt.Sprintf("SELECT id FROM docs ORDER BY id LIMIT 50 OFFSET %d", page*50))
	if err == nil {
		defer rows.Close()
	}
}

func (s *Server) Download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	http.ServeFile(w, r, filepath.Join(uploadDir, name))
}

func (s *Server) Thumbnail(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	http.ServeFile(w, r, filepath.Join(uploadDir, "thumbs", name))
}

func (s *Server) Convert(w http.ResponseWriter, r *http.Request) {
	format := r.FormValue("format")
	out, err := exec.Command("sh", "-c", "pandoc -t "+format+" /srv/in.md").Output()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Write(out)
}

func (s *Server) Version(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("git", "rev-parse", "HEAD").Output()
	w.Write(out)
}

func (s *Server) Preview(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	resp, err := http.Get(target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}

func (s *Server) Health(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get("http://localhost:9000/health")
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	resp.Body.Close()
}

func (s *Server) Login(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
}
