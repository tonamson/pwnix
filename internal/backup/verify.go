package backup

import "context"

// VerifyOptions controls archive verification. Reserved for additive checks;
// verification always authenticates and hashes every archived entry.
type VerifyOptions struct{}

// Inspect authenticates and verifies the archive and returns its manifest.
func Inspect(ctx context.Context, archivePath string, passphrase []byte) (Manifest, error) {
	return walkArchive(ctx, archivePath, passphrase, nil, nil)
}

// Verify authenticates, decrypts and verifies every manifest entry hash/size
// and rejects path traversal, unexpected/duplicate entries and truncation.
func Verify(ctx context.Context, archivePath string, passphrase []byte, _ VerifyOptions) error {
	_, err := walkArchive(ctx, archivePath, passphrase, nil, nil)
	return err
}
