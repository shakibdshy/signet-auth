package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeDotEnv(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDotEnv(t *testing.T) {
	for _, key := range []string{"SIGNET_DEMO_A", "SIGNET_DEMO_B", "SIGNET_DEMO_C", "SIGNET_DEMO_D"} {
		t.Setenv(key, "")
		os.Unsetenv(key)
		t.Cleanup(func() { os.Unsetenv(key) })
	}
	// A variable already in the process environment must win over the file.
	t.Setenv("SIGNET_DEMO_D", "from-process")

	path := writeDotEnv(t, strings.Join([]string{
		"# comment",
		"",
		"SIGNET_DEMO_A=plain",
		"export SIGNET_DEMO_B=\"quoted value\"",
		"SIGNET_DEMO_C='single'",
		"SIGNET_DEMO_D=from-file",
		"malformed line without equals",
		"=no-key",
	}, "\n")+"\n")
	if err := loadDotEnv(path); err != nil {
		t.Fatalf("loadDotEnv: %v", err)
	}
	want := map[string]string{
		"SIGNET_DEMO_A": "plain",
		"SIGNET_DEMO_B": "quoted value",
		"SIGNET_DEMO_C": "single",
		"SIGNET_DEMO_D": "from-process",
	}
	for key, value := range want {
		if got := os.Getenv(key); got != value {
			t.Errorf("%s = %q, want %q", key, got, value)
		}
	}
}

func TestLoadDotEnvMissingFile(t *testing.T) {
	if err := loadDotEnv(filepath.Join(t.TempDir(), ".env")); err != nil {
		t.Fatalf("missing .env: error = %v, want nil", err)
	}
}

func TestParseDotEnvLine(t *testing.T) {
	tests := []struct {
		line string
		ok   bool
		key  string
		val  string
	}{
		{"KEY=value", true, "KEY", "value"},
		{"  KEY = value with spaces  ", true, "KEY", "value with spaces"},
		{"# comment", false, "", ""},
		{"", false, "", ""},
		{"no-equals", false, "", ""},
		{`KEY="a=b"`, true, "KEY", "a=b"},
		{`KEY=""`, true, "KEY", ""},
		{`KEY="unterminated`, true, "KEY", `"unterminated`},
	}
	for _, tt := range tests {
		key, val, ok := parseDotEnvLine(tt.line)
		if ok != tt.ok || key != tt.key || val != tt.val {
			t.Errorf("parseDotEnvLine(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tt.line, key, val, ok, tt.key, tt.val, tt.ok)
		}
	}
}
