package cli

import (
	"fmt"
	"log"

	"github.com/99designs/aws-vault/v6/prompt"
	"github.com/99designs/aws-vault/v6/vault"
	"github.com/99designs/keyring"
	"github.com/alecthomas/kingpin"
)

type MFACommandInput struct {
	ProfileName string
}

func ConfigureMFACommand(app *kingpin.Application, a *AwsVault) {
	cmd := app.Command("mfa", "Manage MFA TOTP secrets")

	// mfa add
	addInput := MFACommandInput{}
	addCmd := cmd.Command("add", "Add a TOTP secret for a profile")
	addCmd.Arg("profile", "Name of the profile").
		Required().
		StringVar(&addInput.ProfileName)
	addCmd.Action(func(c *kingpin.ParseContext) error {
		keyring, err := a.Keyring()
		if err != nil {
			return err
		}
		err = MFAAddCommand(addInput, keyring)
		app.FatalIfError(err, "mfa add")
		return nil
	})

	// mfa remove
	removeInput := MFACommandInput{}
	removeCmd := cmd.Command("remove", "Remove the TOTP secret for a profile").
		Alias("rm")
	removeCmd.Arg("profile", "Name of the profile").
		Required().
		StringVar(&removeInput.ProfileName)
	removeCmd.Action(func(c *kingpin.ParseContext) error {
		keyring, err := a.Keyring()
		if err != nil {
			return err
		}
		err = MFARemoveCommand(removeInput, keyring)
		app.FatalIfError(err, "mfa remove")
		return nil
	})

	// mfa code
	codeInput := MFACommandInput{}
	codeCmd := cmd.Command("code", "Generate a TOTP code for a profile")
	codeCmd.Arg("profile", "Name of the profile").
		Required().
		StringVar(&codeInput.ProfileName)
	codeCmd.Action(func(c *kingpin.ParseContext) error {
		keyring, err := a.Keyring()
		if err != nil {
			return err
		}
		err = MFACodeCommand(codeInput, keyring)
		app.FatalIfError(err, "mfa code")
		return nil
	})

	// mfa list
	listCmd := cmd.Command("list", "List profiles with TOTP secrets").Alias("ls")
	listCmd.Action(func(c *kingpin.ParseContext) error {
		keyring, err := a.Keyring()
		if err != nil {
			return err
		}
		err = MFAListCommand(keyring)
		app.FatalIfError(err, "mfa list")
		return nil
	})
}

func MFAAddCommand(input MFACommandInput, keyring keyring.Keyring) error {
	mfaKeyring := &vault.MFAKeyring{Keyring: keyring}

	// Check if secret already exists
	has, err := mfaKeyring.Has(input.ProfileName)
	if err != nil {
		return err
	}
	if has {
		fmt.Printf("Warning: Profile %q already has an MFA secret. It will be replaced.\n", input.ProfileName)
	}

	fmt.Println("Please enter your TOTP secret key.")
	fmt.Println("You can paste:")
	fmt.Println("  - The base32 secret key from AWS IAM (e.g., JBSWY3DPEHPK3PXP)")
	fmt.Println("  - An otpauth:// URI (e.g., otpauth://totp/...)")
	fmt.Println()

	secret, err := prompt.TerminalPrompt("Enter TOTP secret: ")
	if err != nil {
		return err
	}

	// Validate and normalize the secret
	normalizedSecret, err := vault.ValidateTOTPSecret(secret)
	if err != nil {
		return fmt.Errorf("Invalid TOTP secret: %w", err)
	}

	// Generate a test code to verify it works
	testCode, err := vault.GenerateTOTPCode(normalizedSecret)
	if err != nil {
		return fmt.Errorf("Failed to generate test code: %w", err)
	}

	fmt.Printf("\nTest code generated: %s\n", testCode)
	fmt.Println("Please verify this matches your authenticator app before continuing.")

	confirm, err := prompt.TerminalPrompt("Does this code match? (yes/no): ")
	if err != nil {
		return err
	}

	if confirm != "yes" && confirm != "y" {
		return fmt.Errorf("Setup cancelled - code did not match")
	}

	// Store the secret
	if err := mfaKeyring.Set(input.ProfileName, normalizedSecret); err != nil {
		return err
	}

	fmt.Printf("\nMFA secret added successfully for profile %q\n", input.ProfileName)
	fmt.Printf("You can now use --prompt=native to automatically generate MFA codes.\n")

	return nil
}

func MFARemoveCommand(input MFACommandInput, keyring keyring.Keyring) error {
	mfaKeyring := &vault.MFAKeyring{Keyring: keyring}

	has, err := mfaKeyring.Has(input.ProfileName)
	if err != nil {
		return err
	}
	if !has {
		return fmt.Errorf("Profile %q does not have an MFA secret", input.ProfileName)
	}

	if err := mfaKeyring.Remove(input.ProfileName); err != nil {
		return err
	}

	fmt.Printf("Removed MFA secret for profile %q\n", input.ProfileName)
	return nil
}

func MFACodeCommand(input MFACommandInput, keyring keyring.Keyring) error {
	mfaKeyring := &vault.MFAKeyring{Keyring: keyring}

	secret, err := mfaKeyring.Get(input.ProfileName)
	if err != nil {
		if err == vault.ErrNotFound {
			return fmt.Errorf("Profile %q does not have an MFA secret. Use 'aws-vault mfa add %s' to add one.", input.ProfileName, input.ProfileName)
		}
		return err
	}

	code, err := vault.GenerateTOTPCode(secret)
	if err != nil {
		return err
	}

	fmt.Printf("%s\n", code)
	return nil
}

func MFAListCommand(keyring keyring.Keyring) error {
	mfaKeyring := &vault.MFAKeyring{Keyring: keyring}

	profiles, err := mfaKeyring.Keys()
	if err != nil {
		return err
	}

	if len(profiles) == 0 {
		fmt.Println("No profiles with MFA secrets configured.")
		fmt.Println("Use 'aws-vault mfa add <profile>' to add one.")
		return nil
	}

	fmt.Println("Profiles with MFA secrets:")
	for _, profile := range profiles {
		// Generate current code to show it's working
		secret, err := mfaKeyring.Get(profile)
		if err != nil {
			log.Printf("Warning: Could not retrieve secret for %s: %v", profile, err)
			fmt.Printf("  %s (error)\n", profile)
			continue
		}

		code, err := vault.GenerateTOTPCode(secret)
		if err != nil {
			log.Printf("Warning: Could not generate code for %s: %v", profile, err)
			fmt.Printf("  %s (error)\n", profile)
			continue
		}

		fmt.Printf("  %s (current code: %s)\n", profile, code)
	}

	return nil
}
