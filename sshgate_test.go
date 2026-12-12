package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func appsRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	// todo/data and .ssh exist, so they are refused for the slash and the
	// leading dot, not as missing.
	for _, app := range []string{"todo", "todo/data", ".ssh", "my-app.v2"} {
		if err := os.Mkdir(filepath.Join(root, app), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// self -> . names the apps root itself, which must not be an app.
	if err := os.Symlink(".", filepath.Join(root, "self")); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	return root
}

func envOf(vars map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		value, ok := vars[key]
		return value, ok
	}
}

func TestIsInvocation(t *testing.T) {
	for argv0, want := range map[string]bool{
		"rb-ssh":                        true,
		"-rb-ssh":                       true,
		"/usr/lib/reverse-bin/rb-ssh":   true,
		"reverse-bin-detector":          false,
		"/usr/lib/reverse-bin/rb-ssh-x": false,
	} {
		if got := IsInvocation(argv0); got != want {
			t.Errorf("IsInvocation(%q) = %v, want %v", argv0, got, want)
		}
	}
}

func TestParseAcceptsKeyCommandForms(t *testing.T) {
	root := appsRoot(t)
	for _, argv := range [][]string{
		{"rb-ssh", "todo"},
		{"/usr/lib/reverse-bin/rb-ssh", "todo"},
		{"rb-ssh", "-c", "/usr/lib/reverse-bin/rb-ssh todo"},
		{"rb-ssh", "-c", "rb-ssh todo"},
	} {
		got, err := Parse(argv, envOf(nil), root)
		if err != nil {
			t.Fatalf("Parse(%q): %v", argv, err)
		}
		want := Request{AppDir: filepath.Join(root, "todo"), Command: []string{"bash", "-i"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Parse(%q) = %#v, want %#v", argv, got, want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	root := appsRoot(t)
	for name, argv := range map[string][]string{
		"login shell":         {"-rb-ssh"},
		"login shell with c":  {"-rb-ssh", "-c", "rb-ssh todo"},
		"extra arg in c":      {"rb-ssh", "-c", "rb-ssh todo extra"},
		"no app":              {"rb-ssh"},
		"too many args":       {"rb-ssh", "todo", "extra"},
		"client command in c": {"rb-ssh", "-c", "bash"},
		"extra words in c":    {"rb-ssh", "-c", "rb-ssh todo; bash"},
		"other binary in c":   {"rb-ssh", "-c", "/bin/sh todo"},
		"dot dot":             {"rb-ssh", ".."},
		"dot":                 {"rb-ssh", "."},
		"hidden":              {"rb-ssh", ".ssh"},
		"slash":               {"rb-ssh", "todo/data"},
		"missing app":         {"rb-ssh", "nope"},
		"not a directory":     {"rb-ssh", "file"},
		"symlink outside":     {"rb-ssh", "escape"},
		"symlink to root":     {"rb-ssh", "self"},
	} {
		if got, err := Parse(argv, envOf(nil), root); err == nil {
			t.Errorf("%s: Parse(%q) = %#v, want error", name, argv, got)
		}
	}
}

func TestParseCommand(t *testing.T) {
	root := appsRoot(t)
	tests := []struct {
		name string
		env  map[string]string
		want []string
	}{
		{"interactive", nil, []string{"bash", "-i"}},
		{"empty command is interactive", map[string]string{"SSH_ORIGINAL_COMMAND": ""}, []string{"bash", "-i"}},
		{"one-shot", map[string]string{"SSH_ORIGINAL_COMMAND": "deno task migrate"}, []string{"sh", "-c", "deno task migrate"}},
		{
			"terminal env passthrough",
			map[string]string{"TERM": "xterm-256color", "LANG": "C.UTF-8", "SSH_ORIGINAL_COMMAND": "ls", "HOME": "/ignored", "LD_PRELOAD": "/x.so", "BASH_ENV": "/x"},
			[]string{"/usr/bin/env", "TERM=xterm-256color", "LANG=C.UTF-8", "sh", "-c", "ls"},
		},
	}
	for _, tt := range tests {
		got, err := Parse([]string{"rb-ssh", "my-app.v2"}, envOf(tt.env), root)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !reflect.DeepEqual(got.Command, tt.want) {
			t.Fatalf("%s: command = %q, want %q", tt.name, got.Command, tt.want)
		}
	}
}

func TestParseRefusesFileTransferSubsystems(t *testing.T) {
	root := appsRoot(t)
	for _, cmd := range []string{"/usr/lib/openssh/sftp-server", "internal-sftp", "/usr/lib/sftp-server -l INFO", "scp -t /app/data/x", "scp -f data/x"} {
		_, err := Parse([]string{"rb-ssh", "todo"}, envOf(map[string]string{"SSH_ORIGINAL_COMMAND": cmd}), root)
		if err == nil || !strings.Contains(err.Error(), "sftp/scp") {
			t.Fatalf("Parse with %q: error = %v, want sftp/scp refusal", cmd, err)
		}
	}
}

// TestRunFixesPathAndAgeKey: rb-ssh replaces PATH and SOPS_AGE_KEY_FILE from
// the SSH session with its compiled-in values before planning.
func TestRunFixesPathAndAgeKey(t *testing.T) {
	root := appsRoot(t)
	t.Setenv("PATH", "/client/bin")
	t.Setenv("SOPS_AGE_KEY_FILE", "/client/key")
	t.Setenv("SSH_ORIGINAL_COMMAND", "true")
	for _, key := range passthroughEnv {
		t.Setenv(key, "") // empty: not passed through (TestParseCommand)
	}
	cfg := Config{AppsRoot: root, Path: "/usr/bin:/bin", AgeKeyFile: "/keys/age.key"}
	var got []string
	err := Run(context.Background(), []string{"rb-ssh", "todo"}, cfg, func(_ context.Context, appDir string, command []string) error {
		got = append([]string{appDir, os.Getenv("PATH"), os.Getenv("SOPS_AGE_KEY_FILE")}, command...)
		return nil
	})
	want := []string{filepath.Join(root, "todo"), "/usr/bin:/bin", "/keys/age.key", "sh", "-c", "true"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("Run handed %q (err %v), want %q", got, err, want)
	}
}
