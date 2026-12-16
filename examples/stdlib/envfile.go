package main

// Local-development .env support for the demo.
//
// Go's standard library reads only the process environment (os.Getenv);
// unlike Node.js there is no built-in .env file loading. This loader gives
// the demo the familiar workflow — copy .env.example to .env, fill it in,
// `go run .` — with zero dependencies:
//
//   - a missing file is silently fine (deployed hosts inject real env vars
//     and ship no file at all);
//   - variables already present in the process environment always win, so
//     shell exports and host settings override the file;
//   - blank lines, `#` comments, an optional `export ` prefix and matching
//     single/double quotes around values are handled; there is no variable
//     expansion and no multi-line values.
//
// This is example-only plumbing. Production Go services normally receive
// configuration from the host (secret manager / platform env settings) and
// never read a .env file; the loader is a no-op when no file is present.
import (
	"os"
	"strings"
)

// loadDotEnv loads path into the process environment without overriding
// variables that are already set. A missing file is not an error.
func loadDotEnv(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := parseDotEnvLine(line)
		if !ok {
			continue
		}
		if _, present := os.LookupEnv(key); !present {
			_ = os.Setenv(key, value)
		}
	}
	return nil
}

// parseDotEnvLine parses one KEY=value line. It reports false for blank
// lines, comments and malformed lines, which are skipped.
func parseDotEnvLine(line string) (key, value string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	line = strings.TrimPrefix(line, "export ")
	key, value, found := strings.Cut(line, "=")
	if !found {
		return "", "", false
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return "", "", false
	}
	value = strings.TrimSpace(value)
	if len(value) >= 2 {
		if (value[0] == '"' && value[len(value)-1] == '"') ||
			(value[0] == '\'' && value[len(value)-1] == '\'') {
			value = value[1 : len(value)-1]
		}
	}
	return key, value, true
}
