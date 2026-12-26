package sandbox

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
)

//go:embed torassets/Dockerfile torassets/torrc.template torassets/tor-entrypoint.sh torassets/killswitch.nft
var torAssetsFS embed.FS

const torAssetsDockerfilePath = "torassets/Dockerfile"

func torAssetsFile(name string) ([]byte, error) { return torAssetsFS.ReadFile(name) }

func mustTorAsset(name string) []byte {
	b, err := torAssetsFile(name)
	if err != nil {
		panic(err)
	}
	return b
}

func init() {
	df, err := torAssetsFile(torAssetsDockerfilePath)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(df)
	if err := RegisterToolImage(ToolImageSpec{
		ImageRef:     defaultTorImage,
		BaseImageRef: "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
		Dockerfile:   string(df),
		BuildFiles: map[string][]byte{
			"torrc.template":    mustTorAsset("torassets/torrc.template"),
			"killswitch.nft":    mustTorAsset("torassets/killswitch.nft"),
			"tor-entrypoint.sh": mustTorAsset("torassets/tor-entrypoint.sh"),
		},
		Checksum: "sha256:" + hex.EncodeToString(sum[:]),
	}); err != nil {
		panic(fmt.Sprintf("sandbox: register tor image: %v", err))
	}
}
