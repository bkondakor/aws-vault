package vault

import (
	"encoding/base32"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
)

// GenerateTOTPCode generates a TOTP code from a secret
func GenerateTOTPCode(secret string) (string, error) {
	// Clean the secret - remove spaces and convert to uppercase
	secret = strings.ToUpper(strings.ReplaceAll(secret, " ", ""))

	// Generate the code
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		return "", fmt.Errorf("failed to generate TOTP code: %w", err)
	}

	return code, nil
}

// ValidateTOTPSecret validates and normalizes a TOTP secret
// Accepts both raw base32 secrets and otpauth:// URIs
func ValidateTOTPSecret(input string) (string, error) {
	input = strings.TrimSpace(input)

	// Check if it's an otpauth:// URI
	if strings.HasPrefix(input, "otpauth://") {
		return extractSecretFromURI(input)
	}

	// Otherwise treat it as a raw base32 secret
	secret := strings.ToUpper(strings.ReplaceAll(input, " ", ""))

	// Validate it's valid base32
	_, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		return "", fmt.Errorf("invalid TOTP secret: must be valid base32 or otpauth:// URI")
	}

	return secret, nil
}

// extractSecretFromURI extracts the secret from an otpauth:// URI
func extractSecretFromURI(uri string) (string, error) {
	parsedURL, err := url.Parse(uri)
	if err != nil {
		return "", fmt.Errorf("invalid otpauth URI: %w", err)
	}

	if parsedURL.Scheme != "otpauth" {
		return "", fmt.Errorf("URI must start with otpauth://")
	}

	if parsedURL.Host != "totp" {
		return "", fmt.Errorf("only TOTP is supported (otpauth://totp/...)")
	}

	// Extract the secret from query parameters
	query := parsedURL.Query()
	secret := query.Get("secret")
	if secret == "" {
		return "", fmt.Errorf("no secret found in otpauth URI")
	}

	// Validate it's valid base32
	secret = strings.ToUpper(strings.ReplaceAll(secret, " ", ""))
	_, err = base32.StdEncoding.DecodeString(secret)
	if err != nil {
		return "", fmt.Errorf("invalid secret in otpauth URI: %w", err)
	}

	return secret, nil
}
