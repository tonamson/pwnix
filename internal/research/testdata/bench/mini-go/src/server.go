package main

import (
	"database/sql"
	"net/http"
	"os/exec"
)

// Synthetic benchmark fixture. Planted canary: password = "BENCHSECRET_GO_9f3c2a"
func Handle(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	id := r.URL.Query().Get("id")
	query := "SELECT * FROM users WHERE id = '" + id + "'"
	rows, err := db.Query(query)
	_ = rows
	_ = err
	cmd := "sh -c echo " + id
	exec.Command("sh", "-c", cmd).Run()
}

func main() {}
