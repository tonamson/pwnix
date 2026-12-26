package sandbox

import "embed"

//go:embed torassets/Dockerfile torassets/torrc.template torassets/tor-entrypoint.sh torassets/killswitch.nft
var torAssetsFS embed.FS

const torAssetsDockerfilePath = "torassets/Dockerfile"

func torAssetsFile(name string) ([]byte, error) { return torAssetsFS.ReadFile(name) }
