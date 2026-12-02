package main

// Integration test against a real sudo with I/O logging on. Runs only inside
// the rig container (OTU_SUDO_IOLOG_RIG=1, as a non-root user with
// NOPASSWD sudo, `Defaults log_output, log_input`, root-only shards under
// /opt/weka/traces). See GRE-516.

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func rigOnly(t *testing.T) {
	if os.Getenv("OTU_SUDO_IOLOG_RIG") != "1" {
		t.Skip("needs the sudo I/O-log rig container")
	}
}

func iologBytes(t *testing.T) int64 {
	out, _ := exec.Command("bash", "-c", "sudo -n du -sb /var/log/sudo-io 2>/dev/null | cut -f1").Output()
	var n int64
	for _, c := range strings.TrimSpace(string(out)) {
		n = n*10 + int64(c-'0')
	}
	return n
}

func rigFiles(t *testing.T) []string {
	out, err := exec.Command("bash", "-c", "sudo -n find /opt/weka/traces -name '*.shard'").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(out))
}

func TestRigPreflightSeesSudoIOLog(t *testing.T) {
	rigOnly(t)
	localShell(t, "")
	e, err := preflightHost("rig")
	if err != nil || e.priv != "sudo -n" || !e.iolog || len(e.mounts) == 0 {
		t.Fatalf("preflight: %+v %v", e, err)
	}
	t.Logf("preflight: %s; min free %s", accessNote(e), minFree(e))
}

func TestRigFixedStreamLeavesNoIOLogCopy(t *testing.T) {
	rigOnly(t)
	localShell(t, "")
	files := rigFiles(t)
	e, err := preflightHost("rig")
	if err != nil {
		t.Fatal(err)
	}
	est, err := remoteSize("rig", e.priv, files)
	if err != nil {
		t.Fatal(err)
	}
	before := iologBytes(t)
	tw := tar.NewWriter(io.Discard)
	n, sz, err := streamHostIntoTar(context.Background(), tw, "p/", "rig", e, files, 30*time.Second, testGuard, nil)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	grew := iologBytes(t) - before
	t.Logf("streamed %d files, %s (estimate %s); sudo-io grew %d bytes", n, humanBytes(sz), humanBytes(est), grew)
	if n != len(files) || sz != est {
		t.Fatalf("got %d files / %d bytes, want %d / %d", n, sz, len(files), est)
	}
	if grew > 1<<20 {
		t.Fatalf("sudo I/O log grew by %s — trace data went through sudo", humanBytes(grew))
	}
}

// Negative control: v0.2.0's exact remote command. The disk guard alone must
// stop it before it copies everything into /var/log/sudo-io.
func TestRigOldCommandIsStoppedByDiskGuard(t *testing.T) {
	rigOnly(t)
	localShell(t, "sudo -n tar -cf - --absolute-names --warning=no-file-changed --ignore-failed-read -T -")
	oldPoll := diskGuardPoll
	diskGuardPoll = 100 * time.Millisecond
	t.Cleanup(func() { diskGuardPoll = oldPoll })
	files := rigFiles(t)
	before := iologBytes(t)
	tw := tar.NewWriter(io.Discard)
	_, sz, err := streamHostIntoTar(context.Background(), tw, "p/", "rig", hostEnv{priv: "sudo -n"}, files, 30*time.Second, 48<<20, nil)
	grew := iologBytes(t) - before
	t.Logf("old command: read %s before stop; sudo-io grew %s; err=%v", humanBytes(sz), humanBytes(grew), err)
	if !errors.Is(err, errDiskGuard) {
		t.Fatalf("the disk guard did not stop v0.2.0's command (sudo-io grew %s)", humanBytes(grew))
	}
}

// Listing and sizing still go through sudo (kilobytes): they must work with
// log_input/log_output on, and the size must be exact.
func TestRigListAndSizeUnderSudo(t *testing.T) {
	rigOnly(t)
	localShell(t, "")
	files, err := remoteFilelist("rig", "sudo -n", 0, time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	var shards []string
	for _, f := range files {
		if strings.HasSuffix(f, ".shard") {
			shards = append(shards, f)
		}
	}
	if len(shards) != 4 {
		t.Fatalf("listed %v", files)
	}
	n, err := remoteSize("rig", "sudo -n", shards)
	if err != nil || n != 4*(64<<20) {
		t.Fatalf("size %d %v", n, err)
	}
}
