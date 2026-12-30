package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func exec(t *testing.T, args ...string) (int, output, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	var res output
	if out.Len() > 0 {
		_ = json.Unmarshal(out.Bytes(), &res)
	}
	return code, res, errb.String()
}

func TestForgeHS256(t *testing.T) {
	code, res, errs := exec(t, "-op", "forge", "-alg", "HS256", "-secret", "k3y",
		"-set", "role=admin", "-set", "uid=5", "-kid", "../../x")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if res.Payload["role"] != "admin" {
		t.Fatalf("role=%v", res.Payload["role"])
	}
	if res.Payload["uid"] != float64(5) {
		t.Fatalf("uid should be numeric JSON: %v", res.Payload["uid"])
	}
	if res.Header["kid"] != "../../x" {
		t.Fatalf("kid=%v", res.Header["kid"])
	}
	// verify signature is a valid HS256 over the signing input.
	parts := strings.Split(res.Token, ".")
	if len(parts) != 3 {
		t.Fatalf("token parts=%d", len(parts))
	}
	mac := hmac.New(sha256.New, []byte("k3y"))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if parts[2] != want {
		t.Fatalf("signature mismatch")
	}
}

func TestForgeNoneAndDecode(t *testing.T) {
	_, forged, _ := exec(t, "-op", "forge", "-alg", "none", "-set", "sub=victim")
	if !strings.HasSuffix(forged.Token, ".") {
		t.Fatalf("alg:none token must end with empty sig: %q", forged.Token)
	}
	if forged.Header["alg"] != "none" {
		t.Fatalf("alg=%v", forged.Header["alg"])
	}
	// round-trip: decode the forged token.
	code, dec, errs := exec(t, "-op", "decode", "-token", strings.TrimSuffix(forged.Token, "."))
	if code != 0 {
		t.Fatalf("decode exit %d: %s", code, errs)
	}
	if dec.Payload["sub"] != "victim" {
		t.Fatalf("decoded sub=%v", dec.Payload["sub"])
	}
}

func TestForgeRejects(t *testing.T) {
	if code, _, _ := exec(t, "-op", "forge", "-alg", "HS256"); code == 0 {
		t.Fatal("HS256 without secret must fail")
	}
	if code, _, _ := exec(t, "-op", "forge", "-alg", "RS256", "-secret", "x"); code == 0 {
		t.Fatal("unsupported alg must fail")
	}
	if code, _, _ := exec(t, "-op", "decode", "-token", "not-a-jwt"); code == 0 {
		t.Fatal("garbage token must fail")
	}
}
