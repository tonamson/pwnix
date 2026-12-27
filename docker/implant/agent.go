// Command pwnix-implant is the cross-platform M12 implant agent binary.
// It only validates its non-secret configuration and prints bounded metadata.
// Enrollment tokens and session keys are never embedded in the binary or the
// configuration file; runtime secrets are exchanged through the sealed
// implant protocol after enrollment.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"pwnix/internal/implant"
)

const agentVersion = "m12-t2"

func main() {
	version := flag.Bool("version", false, "print agent version")
	configPath := flag.String("config", "", "path to non-secret agent config JSON")
	flag.Parse()
	if *version {
		fmt.Println(agentVersion)
		return
	}
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "implant: -config is required")
		os.Exit(2)
	}
	info, err := os.Stat(*configPath)
	if err != nil || info.IsDir() || info.Size() > 64<<10 {
		fmt.Fprintln(os.Stderr, "implant: config file is missing or exceeds bound")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "implant: config cannot be read")
		os.Exit(2)
	}
	cfg, err := implant.DecodeConfigJSON(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "implant: config validation failed")
		os.Exit(2)
	}
	out, _ := json.Marshal(map[string]any{
		"version": agentVersion, "implant_id": cfg.ImplantID,
		"platform": cfg.Platform, "architecture": cfg.Architecture,
		"endpoint_count": len(cfg.Endpoints), "tor_only": cfg.TorOnly,
	})
	fmt.Println(string(out))
}
