package prompt

import (
	"fmt"
	"log"
)

// NativeMfaProvider generates TOTP codes automatically using stored secrets
// The actual secret retrieval and code generation is handled by passing a generator function
type NativeMfaProviderFunc func(mfaSerial string) (string, error)

var nativeMfaProviderFunc NativeMfaProviderFunc

// SetNativeMfaProvider sets the function used to generate TOTP codes
// This allows the prompt package to remain independent of the vault package
func SetNativeMfaProvider(f NativeMfaProviderFunc) {
	nativeMfaProviderFunc = f
}

func NativeMfaProvider(mfaSerial string) (string, error) {
	if nativeMfaProviderFunc == nil {
		return "", fmt.Errorf("native MFA provider not initialized")
	}

	log.Printf("Generating MFA code from stored secret")
	code, err := nativeMfaProviderFunc(mfaSerial)
	if err != nil {
		return "", fmt.Errorf("native: %w", err)
	}

	return code, nil
}

func init() {
	Methods["native"] = NativeMfaProvider
}
