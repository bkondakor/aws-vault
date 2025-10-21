package vault

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/99designs/keyring"
)

type MFAKeyring struct {
	Keyring keyring.Keyring
}

type MFASecretData struct {
	Secret string `json:"secret"`
}

const mfaSecretKeyPrefix = "mfa:"

func (m *MFAKeyring) fmtKey(profileName string) string {
	return mfaSecretKeyPrefix + profileName
}

func IsMFASecretKey(k string) bool {
	return strings.HasPrefix(k, mfaSecretKeyPrefix)
}

func (m *MFAKeyring) Has(profileName string) (bool, error) {
	kk, err := m.Keyring.Keys()
	if err != nil {
		return false, err
	}

	key := m.fmtKey(profileName)
	for _, k := range kk {
		if k == key {
			return true, nil
		}
	}

	return false, nil
}

func (m *MFAKeyring) Get(profileName string) (string, error) {
	item, err := m.Keyring.Get(m.fmtKey(profileName))
	if err != nil {
		return "", err
	}

	val := MFASecretData{}
	if err = json.Unmarshal(item.Data, &val); err != nil {
		return "", fmt.Errorf("Invalid MFA secret data in keyring: %w", err)
	}

	return val.Secret, nil
}

func (m *MFAKeyring) Set(profileName, secret string) error {
	val := MFASecretData{
		Secret: secret,
	}

	valJSON, err := json.Marshal(val)
	if err != nil {
		return err
	}

	return m.Keyring.Set(keyring.Item{
		Key:         m.fmtKey(profileName),
		Data:        valJSON,
		Label:       fmt.Sprintf("aws-vault MFA secret for %s", profileName),
		Description: "aws-vault MFA TOTP secret",
	})
}

func (m *MFAKeyring) Remove(profileName string) error {
	return m.Keyring.Remove(m.fmtKey(profileName))
}

func (m *MFAKeyring) RemoveAll() (n int, err error) {
	allKeys, err := m.Keys()
	if err != nil {
		return 0, err
	}
	for _, key := range allKeys {
		if err = m.Remove(key); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (m *MFAKeyring) Keys() (kk []string, err error) {
	allKeys, err := m.Keyring.Keys()
	if err != nil {
		return nil, err
	}

	for _, k := range allKeys {
		if IsMFASecretKey(k) {
			kk = append(kk, strings.TrimPrefix(k, mfaSecretKeyPrefix))
		}
	}

	return kk, nil
}
