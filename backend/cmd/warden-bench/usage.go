package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// watch samples what a container uses, from the machine's cgroups, until the
// returned function is called: the most memory of its processes seen at a time
// (without the page cache), in MB, and its CPU seconds. It is for the report
// alone: both are 0 where the cgroups can't be read (Docker in a VM).
func watch(ctx context.Context, name string) func() (peakMB, cpu float64) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var peak, cpu float64
	go func() {
		defer close(done)
		id := ""
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			if id == "" {
				out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.Id}}", name).Output()
				if id = strings.TrimSpace(string(out)); err != nil || !containerID.MatchString(id) {
					id = ""
					continue
				}
			}
			m, c := usage("/sys/fs/cgroup", id)
			peak, cpu = max(peak, m), max(cpu, c)
		}
	}()
	return func() (float64, float64) {
		cancel()
		<-done
		return peak, cpu
	}
}

// usage reads a container's cgroup, of either version and driver.
func usage(root, id string) (memMB, cpu float64) {
	field := func(file, key string) float64 {
		raw, _ := os.ReadFile(file)
		for line := range strings.Lines(string(raw)) {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && k == key {
				n, _ := strconv.ParseFloat(v, 64)
				return n
			}
		}
		return 0
	}
	// Version 2.
	for _, dir := range []string{"docker/" + id, "system.slice/docker-" + id + ".scope"} {
		dir = filepath.Join(root, dir)
		if m := field(filepath.Join(dir, "memory.stat"), "anon"); m > 0 {
			return m / (1 << 20), field(filepath.Join(dir, "cpu.stat"), "usage_usec") / 1e6
		}
	}
	// Version 1.
	memMB = field(filepath.Join(root, "memory/docker", id, "memory.stat"), "total_rss") / (1 << 20)
	if raw, err := os.ReadFile(filepath.Join(root, "cpuacct/docker", id, "cpuacct.usage")); err == nil {
		n, _ := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
		cpu = n / 1e9
	}
	return memMB, cpu
}
