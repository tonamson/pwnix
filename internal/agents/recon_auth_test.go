package agents

import (
	"strings"
	"testing"
)

func TestReconSkillEmbedsAuthedLadder(t *testing.T) {
	skill, err := RoleSkill(RoleRecon)
	if err != nil {
		t.Fatalf("load recon skill: %v", err)
	}
	c := skill.Content
	wants := []string{
		// Default lab credentials (four exact strings)
		"admin@juice-sh.op", "admin123",
		"bender@juice-sh.op", "OhG0dPlease1nsertLiquor!",
		// Explicit-credential and self-register fallback patterns
		"lab-test-user",
		"/api/Users/",
		"/rest/user/login",
		"recon-",
		"@example.local",
		// Authed enumeration endpoints
		"/rest/basket/",
		"/api/Addresss/",
		"/api/Deliverys/",
		"/rest/user/whoami",
		"/api/Products/",
		"/rest/admin/application-configuration",
		"/rest/chatbot/respond",
		// OWASP token verbatim for benchmark scorer
		"OWASP A01:2021",
	}
	for _, w := range wants {
		if !strings.Contains(c, w) {
			t.Errorf("recon skill missing %q", w)
		}
	}
}

func TestLabCredentialHintsMatchSkill(t *testing.T) {
	skill, err := RoleSkill(RoleRecon)
	if err != nil {
		t.Fatalf("load recon skill: %v", err)
	}
	hints := LabCredentialHints()
	if len(hints) < 2 {
		t.Fatalf("expected at least 2 lab credential hints, got %d", len(hints))
	}
	for _, lc := range hints {
		if !strings.Contains(skill.Content, lc.Email) {
			t.Errorf("recon skill missing email %q", lc.Email)
		}
		if !strings.Contains(skill.Content, lc.Password) {
			t.Errorf("recon skill missing password for %q", lc.Email)
		}
	}
}
