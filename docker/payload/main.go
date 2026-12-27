package main

import (
	"encoding/json"
	"fmt"

	"pwnix/internal/payload"
)

func main() {
	out, _ := json.Marshal(map[string]any{"builder_version": payload.BuilderVersion, "mode": "assigned-target-only"})
	fmt.Println(string(out))
}
