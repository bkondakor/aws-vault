package vault

import (
	"strings"
	"testing"
)

func TestValidateTOTPSecret(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantError bool
	}{
		{
			name:      "valid base32 secret",
			input:     "JBSWY3DPEHPK3PXP",
			wantError: false,
		},
		{
			name:      "valid base32 with spaces",
			input:     "JBSW Y3DP EHPK 3PXP",
			wantError: false,
		},
		{
			name:      "valid lowercase base32",
			input:     "jbswy3dpehpk3pxp",
			wantError: false,
		},
		{
			name:      "valid otpauth URI",
			input:     "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP",
			wantError: false,
		},
		{
			name:      "invalid base32",
			input:     "INVALID!!!",
			wantError: true,
		},
		{
			name:      "invalid otpauth scheme",
			input:     "http://totp/test?secret=JBSWY3DPEHPK3PXP",
			wantError: true,
		},
		{
			name:      "otpauth without secret",
			input:     "otpauth://totp/test",
			wantError: true,
		},
		{
			name:      "hotp not supported",
			input:     "otpauth://hotp/test?secret=JBSWY3DPEHPK3PXP",
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret, err := ValidateTOTPSecret(tt.input)
			if tt.wantError {
				if err == nil {
					t.Errorf("ValidateTOTPSecret() expected error but got none")
				}
			} else {
				if err != nil {
					t.Errorf("ValidateTOTPSecret() unexpected error: %v", err)
				}
				if secret == "" {
					t.Errorf("ValidateTOTPSecret() returned empty secret")
				}
				// Normalized secret should be uppercase and without spaces
				if strings.Contains(secret, " ") {
					t.Errorf("ValidateTOTPSecret() secret contains spaces: %s", secret)
				}
				if secret != strings.ToUpper(secret) {
					t.Errorf("ValidateTOTPSecret() secret not uppercase: %s", secret)
				}
			}
		})
	}
}

func TestGenerateTOTPCode(t *testing.T) {
	// Test with a known secret
	secret := "JBSWY3DPEHPK3PXP"

	code, err := GenerateTOTPCode(secret)
	if err != nil {
		t.Errorf("GenerateTOTPCode() unexpected error: %v", err)
	}

	// TOTP codes should be 6 digits
	if len(code) != 6 {
		t.Errorf("GenerateTOTPCode() code length = %d, want 6", len(code))
	}

	// Code should be numeric
	for _, c := range code {
		if c < '0' || c > '9' {
			t.Errorf("GenerateTOTPCode() code contains non-digit: %s", code)
			break
		}
	}

	// Test with invalid secret
	_, err = GenerateTOTPCode("INVALID!!!")
	if err == nil {
		t.Errorf("GenerateTOTPCode() expected error for invalid secret")
	}
}

func TestExtractSecretFromURI(t *testing.T) {
	tests := []struct {
		name       string
		uri        string
		wantSecret string
		wantError  bool
	}{
		{
			name:       "valid URI",
			uri:        "otpauth://totp/AWS:user@account?secret=JBSWY3DPEHPK3PXP&issuer=AWS",
			wantSecret: "JBSWY3DPEHPK3PXP",
			wantError:  false,
		},
		{
			name:       "simple URI",
			uri:        "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP",
			wantSecret: "JBSWY3DPEHPK3PXP",
			wantError:  false,
		},
		{
			name:      "missing secret",
			uri:       "otpauth://totp/test",
			wantError: true,
		},
		{
			name:      "wrong type",
			uri:       "otpauth://hotp/test?secret=JBSWY3DPEHPK3PXP",
			wantError: true,
		},
		{
			name:      "wrong scheme",
			uri:       "http://totp/test?secret=JBSWY3DPEHPK3PXP",
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret, err := extractSecretFromURI(tt.uri)
			if tt.wantError {
				if err == nil {
					t.Errorf("extractSecretFromURI() expected error but got none")
				}
			} else {
				if err != nil {
					t.Errorf("extractSecretFromURI() unexpected error: %v", err)
				}
				if secret != tt.wantSecret {
					t.Errorf("extractSecretFromURI() secret = %s, want %s", secret, tt.wantSecret)
				}
			}
		})
	}
}
