//go:build ignore

// This path is constrained by Go to GOOS=windows because of its filename
// suffix. The portable QEMU Windows VM network/adapter implementation lives in
// qemu_labwindows.go so it compiles and is tested on linux as well.
package runtime
