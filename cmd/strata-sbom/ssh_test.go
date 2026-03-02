package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDetectPublicIP(t *testing.T) {
	ip, err := detectPublicIP()
	if err != nil {
		t.Skip("No internet connectivity, skipping public IP detection test")
	}
	assert.NotEmpty(t, ip)
	// Should be a valid IP address (not contain whitespace or newlines).
	assert.NotContains(t, ip, "\n")
	assert.NotContains(t, ip, " ")
}

func TestSHA256Hex(t *testing.T) {
	// SHA256 of empty string is well-known.
	expected := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	assert.Equal(t, expected, sha256Hex([]byte{}))
}

func TestSHA256Hex_Data(t *testing.T) {
	// SHA256 of "hello" is well-known.
	expected := "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	assert.Equal(t, expected, sha256Hex([]byte("hello")))
}

func TestGenerateSBOMScript(t *testing.T) {
	script := generateSBOMScript()
	assert.Contains(t, string(script), "#!/bin/bash")
	assert.Contains(t, string(script), "syft")
	assert.Contains(t, string(script), "sha256sum")
	assert.Contains(t, string(script), "sbom.cdx.json")
}
