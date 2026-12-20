package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"

	"pwnix/internal/dind"
	"pwnix/internal/platform"
)

// ToolImageSpec describes a lazily built tool image inside dind. Dockerfile is
// the build Dockerfile; BuildFiles are additional context files copied into
// the build context (relative safe paths only). RequiredLabels, when set,
// pins reproducible build provenance (tool/version/Dockerfile checksum/base
// digest) verified via image config labels before accepting an existing tag
// and again after a lazy build. Docker image IDs are build-specific and are
// intentionally not compared across hosts.
type ToolImageSpec struct {
	ImageRef       string
	BaseImageRef   string
	Dockerfile     string
	BuildFiles     map[string][]byte
	Checksum       string
	RequiredLabels map[string]string
}

var (
	toolImagesMu sync.RWMutex
	toolImages   = map[string]ToolImageSpec{}
)

var toolImageChecksumPattern = func(s string) bool {
	if !strings.HasPrefix(s, "sha256:") || len(s) != len("sha256:")+64 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(s, "sha256:"))
	if err != nil {
		return false
	}
	return strings.ToLower(s) == s
}

// RegisterToolImage registers a lazy tool image specification. Empty,
// malformed, or duplicate specifications are rejected fail-closed.
func RegisterToolImage(spec ToolImageSpec) error {
	if strings.TrimSpace(spec.ImageRef) == "" || spec.ImageRef != strings.TrimSpace(spec.ImageRef) {
		return errors.New("sandbox: tool image ref is required")
	}
	if strings.TrimSpace(spec.BaseImageRef) == "" || spec.BaseImageRef != strings.TrimSpace(spec.BaseImageRef) {
		return fmt.Errorf("sandbox: tool image %q base image ref is required", spec.ImageRef)
	}
	if strings.TrimSpace(spec.Dockerfile) == "" {
		return fmt.Errorf("sandbox: tool image %q Dockerfile is required", spec.ImageRef)
	}
	if spec.Checksum != "" && !toolImageChecksumPattern(spec.Checksum) {
		return fmt.Errorf("sandbox: tool image %q checksum must be sha256:<64 lowercase hex>", spec.ImageRef)
	}
	for key, value := range spec.RequiredLabels {
		if key == "" || key != strings.TrimSpace(key) || len(key) > 256 || strings.ContainsAny(key, "\x00\r\n") {
			return fmt.Errorf("sandbox: tool image %q required label key %q is invalid", spec.ImageRef, key)
		}
		if len(value) > 1024 || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("sandbox: tool image %q required label %q value is invalid", spec.ImageRef, key)
		}
	}
	for name := range spec.BuildFiles {
		if name == "" || name != strings.TrimSpace(name) || name == "Dockerfile" ||
			strings.HasPrefix(name, "/") || strings.Contains(name, "\\") ||
			strings.Contains(name, "..") || path.Clean(name) != name {
			return fmt.Errorf("sandbox: tool image %q build file %q is invalid", spec.ImageRef, name)
		}
	}
	toolImagesMu.Lock()
	defer toolImagesMu.Unlock()
	if _, exists := toolImages[spec.ImageRef]; exists {
		return fmt.Errorf("sandbox: duplicate tool image spec %q", spec.ImageRef)
	}
	toolImages[spec.ImageRef] = cloneToolImageSpec(spec)
	return nil
}

// LookupToolImage returns a copy of the named tool image specification.
func LookupToolImage(ref string) (ToolImageSpec, bool) {
	toolImagesMu.RLock()
	defer toolImagesMu.RUnlock()
	spec, ok := toolImages[ref]
	if !ok {
		return ToolImageSpec{}, false
	}
	return cloneToolImageSpec(spec), true
}

func cloneToolImageSpec(spec ToolImageSpec) ToolImageSpec {
	if spec.BuildFiles != nil {
		files := make(map[string][]byte, len(spec.BuildFiles))
		for name, data := range spec.BuildFiles {
			files[name] = append([]byte(nil), data...)
		}
		spec.BuildFiles = files
	}
	if spec.RequiredLabels != nil {
		labels := make(map[string]string, len(spec.RequiredLabels))
		for key, value := range spec.RequiredLabels {
			labels[key] = value
		}
		spec.RequiredLabels = labels
	}
	return spec
}

func legacyIntelToolImageSpec() ToolImageSpec {
	sum := sha256.Sum256([]byte(intelToolsDockerfile))
	return ToolImageSpec{
		ImageRef:     defaultIntelToolsImage,
		BaseImageRef: intelToolsBaseImageRef,
		Dockerfile:   intelToolsDockerfile,
		Checksum:     "sha256:" + hex.EncodeToString(sum[:]),
	}
}

func init() {
	if err := RegisterToolImage(legacyIntelToolImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register intel tools image: %v", err))
	}
}

func (m *Manager) toolImageLock(ref string) *sync.Mutex {
	m.toolImageMu.Lock()
	defer m.toolImageMu.Unlock()
	if m.toolImageLocks == nil {
		m.toolImageLocks = map[string]*sync.Mutex{}
	}
	lock, ok := m.toolImageLocks[ref]
	if !ok {
		lock = &sync.Mutex{}
		m.toolImageLocks[ref] = lock
	}
	return lock
}

// EnsureToolImage ensures imageRef exists in dind before a tool run. Images
// registered in the generic tool image registry are built lazily from their
// Dockerfile/BuildFiles with a per-image build lock; unknown images must
// already exist. Failures are per-image and never affect worker startup.
func (m *Manager) EnsureToolImage(ctx context.Context, imageRef string) error {
	engine, err := m.requireEngine()
	if err != nil {
		return err
	}
	ref := strings.TrimSpace(imageRef)
	if ref == "" {
		return errors.New("sandbox: tool image is required")
	}
	present, err := engine.ImageInspect(ctx, ref)
	if err != nil {
		return fmt.Errorf("inspect tool image %q: %w", ref, err)
	}
	if present {
		if spec, ok := LookupToolImage(ref); ok {
			return verifyToolImageProvenance(ctx, engine, spec)
		}
		return nil
	}
	spec, ok := LookupToolImage(ref)
	if !ok && ref == m.intelToolsImage() {
		fallback := legacyIntelToolImageSpec()
		fallback.ImageRef = ref
		spec, ok = fallback, true
	}
	if !ok {
		return fmt.Errorf("ensure tool image %q: no lazy builder registered for this image", ref)
	}
	lock := m.toolImageLock(ref)
	lock.Lock()
	defer lock.Unlock()
	// Re-check under the per-image build lock so concurrent first uses share
	// exactly one build.
	present, err = engine.ImageInspect(ctx, ref)
	if err != nil {
		return fmt.Errorf("inspect tool image %q: %w", ref, err)
	}
	if present {
		return verifyToolImageProvenance(ctx, engine, spec)
	}
	return m.ensureRegisteredToolImage(ctx, engine, spec)
}

func verifyToolImageProvenance(ctx context.Context, engine *dind.Client, spec ToolImageSpec) error {
	if len(spec.RequiredLabels) == 0 {
		return nil
	}
	meta, err := engine.ImageMetadata(ctx, spec.ImageRef)
	if err != nil {
		return platform.Wrap(platform.CodeREAIntegrityMismatch, err,
			fmt.Sprintf("inspect tool image %q provenance labels", spec.ImageRef))
	}
	if strings.TrimSpace(meta.ID) == "" {
		return platform.Errorf(platform.CodeREAIntegrityMismatch,
			"tool image %q has no image ID", spec.ImageRef)
	}
	keys := make([]string, 0, len(spec.RequiredLabels))
	for key := range spec.RequiredLabels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		expected := spec.RequiredLabels[key]
		actual, ok := meta.Labels[key]
		if !ok || actual != expected {
			return platform.Errorf(platform.CodeREAIntegrityMismatch,
				"tool image %q provenance label %q mismatch: expected %q, got %q",
				spec.ImageRef, key, expected, actual)
		}
	}
	return nil
}

func (m *Manager) ensureRegisteredToolImage(ctx context.Context, engine *dind.Client, spec ToolImageSpec) error {
	ref := spec.ImageRef
	basePresent, err := engine.ImageInspect(ctx, spec.BaseImageRef)
	if err != nil {
		return fmt.Errorf("ensure tool image %q: inspect base image %q: %w", ref, spec.BaseImageRef, err)
	}
	if !basePresent {
		if err := engine.PullImage(ctx, spec.BaseImageRef); err != nil {
			return fmt.Errorf("ensure tool image %q: pull base image %q: %w", ref, spec.BaseImageRef, err)
		}
	}
	files := make([]tarFile, 0, len(spec.BuildFiles)+1)
	files = append(files, tarFile{name: "Dockerfile", data: []byte(spec.Dockerfile), mode: 0o644})
	names := make([]string, 0, len(spec.BuildFiles))
	for name := range spec.BuildFiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		files = append(files, tarFile{name: name, data: spec.BuildFiles[name], mode: 0o644})
	}
	contextTar, err := buildContextTar(files)
	if err != nil {
		return fmt.Errorf("ensure tool image %q: build context: %w", ref, err)
	}
	if err := engine.BuildImage(ctx, bytes.NewReader(contextTar), ref); err != nil {
		return fmt.Errorf("ensure tool image %q: build failed: %w", ref, err)
	}
	built, err := engine.ImageInspect(ctx, ref)
	if err != nil {
		return fmt.Errorf("ensure tool image %q: verify after build: %w", ref, err)
	}
	if !built {
		return fmt.Errorf("ensure tool image %q: image missing after build", ref)
	}
	return verifyToolImageProvenance(ctx, engine, spec)
}
