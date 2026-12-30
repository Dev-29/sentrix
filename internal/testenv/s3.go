//go:build integration

package testenv

import (
	"crypto/rand"
	"net"
	"os/exec"
	"strings"
	"testing"

	"sentrix/internal/store/clickhouse"
)

// s3Image is the Versity S3 gateway, which stores objects as files.
const s3Image = "versity/versitygw:v1.12.0@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158"

// Bucket returns an empty bucket on a new S3-compatible server that ClickHouse can
// reach. The server is removed when the test ends.
func Bucket(t *testing.T) clickhouse.Bucket {
	t.Helper()
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "docker", args...).CombinedOutput() //nolint:gosec // only constants and random names
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	_, port, err := net.SplitHostPort(load(t).ClickHouse.Addr)
	if err != nil {
		t.Fatal(err)
	}
	network := docker("ps", "--filter", "publish="+port, "--format", "{{.Networks}}")
	b := clickhouse.Bucket{AccessKey: rand.Text(), SecretKey: rand.Text()}
	name := "siem-test-s3-" + strings.ToLower(rand.Text()[:8])
	docker("run", "--detach", "--name", name, "--network", network, "--tmpfs", "/data",
		"--env", "ROOT_ACCESS_KEY="+b.AccessKey, "--env", "ROOT_SECRET_KEY="+b.SecretKey, "--entrypoint", "sh", s3Image,
		"-c", "mkdir /data/logs && exec versitygw --port :7070 posix /data")
	t.Cleanup(func() {
		if out, err := exec.Command("docker", "rm", "--force", "--volumes", name).CombinedOutput(); err != nil { //nolint:noctx,gosec // the context of the test has ended
			t.Errorf("remove %s: %v\n%s", name, err, out)
		}
	})
	b.URL = "http://" + name + ":7070/logs/siem"
	return b
}
