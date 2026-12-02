package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readTarNames(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("tar not readable: %v", err)
		}
		d, _ := io.ReadAll(tr)
		out[h.Name] = d
	}
}

func leftoverTempDirs(t *testing.T) []string {
	m, _ := filepath.Glob("/tmp/.offline_traces_uploader.*")
	return m
}

// The real remote script (named pipe, no sudo since priv is ""): every byte
// arrives intact, and the remote temp dir is gone afterwards.
func TestStreamScriptRealPathRoundTrip(t *testing.T) {
	files := tempFiles(t, 5, 300<<10)
	before := leftoverTempDirs(t)
	localShell(t, "")
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	n, _, err := streamHostIntoTar(context.Background(), tw, "p/", "h1", hostEnv{}, files, 10*time.Second, testGuard, nil)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	tw.Close()
	if n != 5 {
		t.Fatalf("files streamed = %d, want 5", n)
	}
	got := readTarNames(t, buf.Bytes())
	for _, f := range files {
		want, _ := os.ReadFile(f)
		name := "p/hosts/h1/other/" + filepath.Base(f)
		if !bytes.Equal(got[name], want) {
			t.Fatalf("%s differs or is missing (have %d entries)", name, len(got))
		}
	}
	if after := leftoverTempDirs(t); len(after) > len(before) {
		t.Fatalf("remote temp dir left behind: %v", after)
	}
}

// sudo/tar dying before it opens the pipe must not leave cat waiting forever.
func TestStreamScriptPrivFailureDoesNotHang(t *testing.T) {
	files := tempFiles(t, 1, 1<<10)
	localShell(t, "")
	old := remoteStream
	remoteStream = func(priv string, files []string) (string, string) { return old("false", files) }
	t.Cleanup(func() { remoteStream = old })
	start := time.Now()
	var buf bytes.Buffer
	_, _, err := streamHostIntoTar(context.Background(), tar.NewWriter(&buf), "p/", "h1", hostEnv{}, files, 60*time.Second, testGuard, nil)
	if err == nil || errors.Is(err, errStalled) {
		t.Fatalf("want a prompt 'no data' error, got %v", err)
	}
	if el := time.Since(start); el > 10*time.Second {
		t.Fatalf("took %s: cat waited on the pipe", el)
	}
}

// A host whose free space falls while it streams is stopped (the JHU case:
// something on the host keeps a copy of the transfer).
func TestDiskGuardStopsStream(t *testing.T) {
	files := tempFiles(t, 2, 512<<10)
	localShell(t, "tar -cf - --absolute-names -T - | { head -c 100000; sleep 20; cat; }")
	cnt := filepath.Join(t.TempDir(), "n")
	oldDf, oldPoll := remoteDfCmd, diskGuardPoll
	remoteDfCmd = fmt.Sprintf(`cat >/dev/null; n=$(cat %[1]s 2>/dev/null || echo 0); echo $((n+1)) > %[1]s; `+
		`echo "df /var/log $((20000000000 - n*2000000000)) 40000000000"; echo "df / 30000000000 40000000000"`, cnt)
	diskGuardPoll = 200 * time.Millisecond
	t.Cleanup(func() { remoteDfCmd, diskGuardPoll = oldDf, oldPoll })
	start := time.Now()
	var buf bytes.Buffer
	_, _, err := streamHostIntoTar(context.Background(), tar.NewWriter(&buf), "p/", "h1", hostEnv{}, files, 60*time.Second, testGuard, nil)
	if !errors.Is(err, errDiskGuard) || !strings.Contains(err.Error(), "/var/log") {
		t.Fatalf("want errDiskGuard naming /var/log, got %v", err)
	}
	if el := time.Since(start); el > 10*time.Second {
		t.Fatalf("guard took %s", el)
	}
}

// No baseline possible = do not start streaming at all.
func TestDiskGuardRefusesUnwatchableHost(t *testing.T) {
	localShell(t, "tar -cf - --absolute-names -T -")
	old := remoteDfCmd
	remoteDfCmd = "cat >/dev/null; exit 1"
	t.Cleanup(func() { remoteDfCmd = old })
	var buf bytes.Buffer
	_, _, err := streamHostIntoTar(context.Background(), tar.NewWriter(&buf), "p/", "h1", hostEnv{}, tempFiles(t, 1, 10), 10*time.Second, testGuard, nil)
	if !errors.Is(err, errDiskGuard) {
		t.Fatalf("want errDiskGuard, got %v", err)
	}
}

func TestDiskShrunk(t *testing.T) {
	g := int64(3) << 30
	base := map[string]mountFree{"/": {50 << 30, 100 << 30}, "/var/log": {8 << 30, 100 << 30}}
	if w := diskShrunk(base, map[string]mountFree{"/": {48 << 30, 100 << 30}, "/var/log": {8 << 30, 100 << 30}}, g); w != "" {
		t.Fatalf("2 GiB drop under a 3 GiB guard tripped: %s", w)
	}
	if w := diskShrunk(base, map[string]mountFree{"/": {46 << 30, 100 << 30}}, g); !strings.HasPrefix(w, "/ lost") {
		t.Fatalf("4 GiB drop did not trip: %q", w)
	}
	// already under 5% free: 512 MiB is enough
	low := map[string]mountFree{"/var/log": {4 << 30, 100 << 30}}
	if w := diskShrunk(low, map[string]mountFree{"/var/log": {(4 << 30) - (512 << 20), 100 << 30}}, g); w == "" {
		t.Fatal("512 MiB drop on a nearly full fs did not trip")
	}
}

func fakePreflight(t *testing.T, out string) {
	old := sshCommand
	sshCommand = func(ctx context.Context, host, remote string) *exec.Cmd {
		return exec.CommandContext(ctx, "bash", "-c", "cat >/dev/null; printf '"+out+"'")
	}
	t.Cleanup(func() { sshCommand = old })
}

func TestPreflight(t *testing.T) {
	fakePreflight(t, `uid=0\nshell=/bin/bash\ndf / 100 200\ndf /var/log 50 100\n`)
	e, err := preflightHost("h")
	if err != nil || e.priv != "" || len(e.mounts) != 2 || e.mounts["/var/log"].avail != 50 {
		t.Fatalf("root: %+v %v", e, err)
	}
	fakePreflight(t, `uid=1000\nshell=/bin/bash\nsudo=ok\niolog=on\ndf / 100 200\n`)
	if e, err = preflightHost("h"); err != nil || e.priv != "sudo -n" || !e.iolog {
		t.Fatalf("sudo+iolog: %+v %v", e, err)
	}
	fakePreflight(t, `uid=1000\nshell=/bin/bash\nsudo=fail\n`)
	if _, err = preflightHost("h"); err == nil || !strings.Contains(err.Error(), "passwordless sudo") {
		t.Fatalf("no sudo: %v", err)
	}
	fakePreflight(t, `uid=0\nshell=/usr/bin/tlog-rec-session\n`)
	if _, err = preflightHost("h"); err == nil || !strings.Contains(err.Error(), "tlog") {
		t.Fatalf("tlog: %v", err)
	}
}

// v0.2.0 summed only the last xargs batch. ~3,000 long paths force several.
func TestRemoteSizeSumsEveryBatch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 60))
	os.MkdirAll(dir, 0755)
	var files []string
	var want int64
	for i := 0; i < 3000; i++ {
		p := filepath.Join(dir, fmt.Sprintf("wekanode_slot4_main_compute1_0008_%05d_2026-Nov-25-15-20-18.shard", i))
		sz := 100 + i%37
		os.WriteFile(p, make([]byte, sz), 0644)
		files = append(files, p)
		want += int64(sz)
	}
	localShell(t, "")
	got, err := remoteSize("h", "", files)
	if err != nil || got != want {
		t.Fatalf("size = %d (%v), want %d", got, err, want)
	}
	// and the old command really did undercount on this input
	old := exec.Command("bash", "-c", "xargs -r -d '\\n' du -cb 2>/dev/null | tail -1 | cut -f1")
	old.Stdin = strings.NewReader(strings.Join(files, "\n") + "\n")
	ob, _ := old.Output()
	var oldN int64
	fmt.Sscanf(strings.TrimSpace(string(ob)), "%d", &oldN)
	if oldN >= want {
		t.Logf("note: old du command did not undercount here (%d vs %d)", oldN, want)
	} else {
		t.Logf("old du command: %d of %d bytes (%.0f%%)", oldN, want, float64(oldN)*100/float64(want))
	}
}

func TestOverCap(t *testing.T) {
	if overCap(opts{maxGiB: 100}, 99<<30) != "" || overCap(opts{maxGiB: 0}, 900<<30) != "" {
		t.Fatal("under cap / no cap refused")
	}
	if !strings.Contains(overCap(opts{maxGiB: 100}, 228<<30), "-hosts") {
		t.Fatal("over cap not refused")
	}
}
