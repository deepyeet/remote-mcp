//go:build linux

package host

import (
	"os"
	"sort"

	"golang.org/x/sys/unix"
)

func diskUsage() ([]map[string]any, error) {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	seen := map[string]bool{}
	for _, m := range parseMounts(string(data)) {
		if pseudoFS[m.FSType] || seen[m.Target] {
			continue
		}
		seen[m.Target] = true
		var st unix.Statfs_t
		if err := unix.Statfs(m.Target, &st); err != nil {
			continue
		}
		total := st.Blocks * uint64(st.Bsize)
		if total == 0 {
			continue
		}
		avail := st.Bavail * uint64(st.Bsize)
		free := st.Bfree * uint64(st.Bsize)
		used := total - free
		out = append(out, map[string]any{
			"mount": m.Target, "source": m.Source, "fstype": m.FSType,
			"total_bytes": total, "used_bytes": used, "available_bytes": avail,
			"used_percent": round2(float64(used) / float64(total) * 100),
		})
	}
	// Bind mounts repeat one filesystem at several targets; keep the
	// shortest mount path per source+size.
	sort.Slice(out, func(i, j int) bool {
		return len(out[i]["mount"].(string)) < len(out[j]["mount"].(string))
	})
	deduped := out[:0]
	seenFS := map[string]bool{}
	for _, d := range out {
		key := d["source"].(string) + "|" + d["fstype"].(string)
		if seenFS[key] {
			continue
		}
		seenFS[key] = true
		deduped = append(deduped, d)
	}
	out = deduped
	sort.Slice(out, func(i, j int) bool {
		return out[i]["mount"].(string) < out[j]["mount"].(string)
	})
	if len(out) > 20 {
		out = out[:20]
	}
	return out, nil
}
