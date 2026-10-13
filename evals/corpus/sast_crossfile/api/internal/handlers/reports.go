package handlers

import (
	"io"
	"net/http"
	"strconv"

	"example.com/api/internal/store"
)

func Report(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	f, err := store.OpenReport(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	io.Copy(w, f)
}

func Archive(w http.ResponseWriter, r *http.Request) {
	year, err := strconv.Atoi(r.URL.Query().Get("year"))
	if err != nil {
		http.Error(w, "bad year", http.StatusBadRequest)
		return
	}
	f, err := store.OpenArchive(year)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	io.Copy(w, f)
}
