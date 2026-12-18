package mockpass_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const fakeDocker = `#!/bin/sh
case "$1 $2" in
"info "*) exit "${FAKE_DOCKER_INFO_EXIT:-0}" ;;
"compose version") exit "${FAKE_COMPOSE_EXIT:-0}" ;;
esac
printf '%s|%s|%s:%s\n' "$*" "${MOCK_CONFIG_DIR:-}" "${MOCK_UID:-}" "${MOCK_GID:-}" >> "$FAKE_DOCKER_LOG"
`

type scriptRun struct {
	stdout, stderr, dockerCalls string
	exitCode                    int
}

type scriptEnv struct {
	binDir, workDir, dockerLog string
	extraEnv                   []string
}

func newScriptEnv(t *testing.T) *scriptEnv {
	t.Helper()
	env := &scriptEnv{binDir: t.TempDir(), workDir: t.TempDir()}
	env.dockerLog = filepath.Join(t.TempDir(), "docker.log")
	for _, tool := range []string{"mkdir", "id", "dirname", "cat"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(env.binDir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	env.addTool(t, "docker", fakeDocker)
	return env
}

func (env *scriptEnv) addTool(t *testing.T, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(env.binDir, name), []byte(script), 0o755); err != nil { //nolint:gosec // test stub must be executable
		t.Fatal(err)
	}
}

func (env *scriptEnv) run(t *testing.T, args ...string) scriptRun {
	t.Helper()
	script, err := filepath.Abs("mockpass.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/bin/sh", append([]string{script}, args...)...) //nolint:gosec // args come from test cases
	cmd.Dir = env.workDir
	cmd.Env = append([]string{"PATH=" + env.binDir, "FAKE_DOCKER_LOG=" + env.dockerLog}, env.extraEnv...)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	var result scriptRun
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatal(err)
		}
		result.exitCode = exitErr.ExitCode()
	}
	calls, err := os.ReadFile(env.dockerLog)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	result.stdout, result.stderr, result.dockerCalls = stdout.String(), stderr.String(), string(calls)
	return result
}

func composeCall(t *testing.T, args string) string {
	t.Helper()
	repoDir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	repoDir, err = filepath.EvalSymlinks(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	return "compose --project-name mockpass --file " + filepath.Join(repoDir, "compose.yaml") + " " + args
}

func realPath(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func TestStartCreatesConfigFolderAndRunsComposeAsHostUser(t *testing.T) {
	env := newScriptEnv(t)
	configDir := filepath.Join(t.TempDir(), "my-app", "mockpass")

	result := env.run(t, "start", "--config", configDir)

	if result.exitCode != 0 {
		t.Fatalf("exit = %d, stderr = %q", result.exitCode, result.stderr)
	}
	if info, err := os.Stat(configDir); err != nil || !info.IsDir() {
		t.Fatalf("config folder not created: %v", err)
	}
	want := fmt.Sprintf("%s|%s|%d:%d\n", composeCall(t, "up --detach --build"), realPath(t, configDir), os.Getuid(), os.Getgid())
	if result.dockerCalls != want {
		t.Fatalf("docker calls = %q, want %q", result.dockerCalls, want)
	}
	if !strings.Contains(result.stdout, "http://127.0.0.1:5156") {
		t.Fatalf("stdout = %q, want the mockpass URL", result.stdout)
	}
}

func TestStartResolvesRelativeConfigAgainstCallerFolder(t *testing.T) {
	for _, args := range [][]string{{"--config", "mockpass"}, {"--config=mockpass"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			env := newScriptEnv(t)

			result := env.run(t, append([]string{"start"}, args...)...)

			wantDir := filepath.Join(realPath(t, env.workDir), "mockpass")
			if result.exitCode != 0 || !strings.Contains(result.dockerCalls, "|"+wantDir+"|") {
				t.Fatalf("exit = %d, docker calls = %q, want config dir %q", result.exitCode, result.dockerCalls, wantDir)
			}
		})
	}
}

func TestUsageErrorsExitTwoWithoutCallingCompose(t *testing.T) {
	cases := map[string][]string{
		"no command":       {},
		"unknown command":  {"restart"},
		"start no config":  {"start"},
		"config no folder": {"start", "--config"},
		"unknown option":   {"start", "--config", "dir", "--issuer", "x"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			env := newScriptEnv(t)

			result := env.run(t, args...)

			if result.exitCode != 2 || !strings.Contains(result.stderr, "Usage: ./mockpass.sh") || result.dockerCalls != "" {
				t.Fatalf("exit = %d, stderr = %q, docker calls = %q", result.exitCode, result.stderr, result.dockerCalls)
			}
		})
	}
}

func TestDockerProblemsExplainHowToFixThem(t *testing.T) {
	cases := []struct {
		name, want string
		setup      func(t *testing.T, env *scriptEnv)
	}{
		{
			name: "docker missing",
			want: "Install Docker Desktop or Colima",
			setup: func(t *testing.T, env *scriptEnv) {
				if err := os.Remove(filepath.Join(env.binDir, "docker")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:  "daemon down with Docker Desktop",
			want:  "Start Docker first: open Docker Desktop",
			setup: func(_ *testing.T, env *scriptEnv) { env.extraEnv = []string{"FAKE_DOCKER_INFO_EXIT=1"} },
		},
		{
			name: "daemon down with Colima",
			want: "Start Docker first: colima start",
			setup: func(t *testing.T, env *scriptEnv) {
				env.extraEnv = []string{"FAKE_DOCKER_INFO_EXIT=1"}
				env.addTool(t, "colima", "#!/bin/sh\nexit 1\n")
			},
		},
		{
			name:  "compose plugin missing",
			want:  "Install the Docker Compose v2 plugin",
			setup: func(_ *testing.T, env *scriptEnv) { env.extraEnv = []string{"FAKE_COMPOSE_EXIT=1"} },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newScriptEnv(t)
			tc.setup(t, env)
			configDir := filepath.Join(env.workDir, "mockpass")

			result := env.run(t, "start", "--config", configDir)

			if result.exitCode != 1 || !strings.Contains(result.stderr, tc.want) || result.dockerCalls != "" {
				t.Fatalf("exit = %d, stderr = %q, docker calls = %q", result.exitCode, result.stderr, result.dockerCalls)
			}
			if _, err := os.Stat(configDir); !os.IsNotExist(err) {
				t.Fatalf("config folder created before Docker check: %v", err)
			}
		})
	}
}

func TestCommandsMapToCompose(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{args: []string{"stop"}, want: "down"},
		{args: []string{"logs", "--follow", "--tail", "50"}, want: "logs --follow --tail 50"},
		{args: []string{"status"}, want: "ps"},
	}
	for _, tc := range cases {
		t.Run(tc.args[0], func(t *testing.T) {
			env := newScriptEnv(t)

			result := env.run(t, tc.args...)

			want := composeCall(t, tc.want) + "||:\n"
			if result.exitCode != 0 || result.dockerCalls != want {
				t.Fatalf("exit = %d, docker calls = %q, want %q", result.exitCode, result.dockerCalls, want)
			}
		})
	}
}

func TestHelpPrintsUsage(t *testing.T) {
	for _, arg := range []string{"help", "-h", "--help"} {
		t.Run(arg, func(t *testing.T) {
			result := newScriptEnv(t).run(t, arg)

			if result.exitCode != 0 || !strings.Contains(result.stdout, "start --config <folder>") {
				t.Fatalf("exit = %d, stdout = %q", result.exitCode, result.stdout)
			}
		})
	}
}
