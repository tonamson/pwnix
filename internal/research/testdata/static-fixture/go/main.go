package main

import (
	"database/sql"
	"net/http"
	"os/exec"

	"github.com/go-chi/chi/v5"
)

var db *sql.DB

func LookupUser(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	query := "SELECT id, name FROM users WHERE id = " + id
	rows, err := db.Query(query)
	_ = rows
	_ = err
}

func Ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := exec.Command("sh", "-c", "ping -c 1 "+host)
	_ = cmd.Run()
}

func LookupUserSafe(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, err := db.Query("SELECT id, name FROM users WHERE id = ?", id)
	_ = rows
	_ = err
}

func RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return next
}

func main() {
	r := chi.NewRouter()
	r.Get("/users", LookupUser)
	r.Get("/ping", RequireAuth(Ping))
	r.Get("/safe", LookupUserSafe)
	_ = r
}
