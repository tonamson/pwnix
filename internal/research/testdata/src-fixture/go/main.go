package main

import (
	"database/sql"
	"net/http"

	"github.com/go-chi/chi/v5"
)

import "os/exec"

var db *sql.DB

const defaultLimit = 10

type User struct {
	ID int
}

func GetUser(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, err := db.Query("SELECT id, name FROM users WHERE id = " + id)
	_ = rows
	_ = err
	helper()
}

func helper() {
	cmd := exec.Command("id")
	_ = cmd
}

func RequireAuth(next http.Handler) http.Handler {
	return next
}

func main() {
	r := chi.NewRouter()
	r.Get("/users", RequireAuth(GetUser))
	http.HandleFunc("/health", helper)
	_ = r
}
