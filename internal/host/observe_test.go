package host

import (
	"strings"
	"testing"
)

func TestValidateUnitName(t *testing.T) {
	valid := []string{"remote-mcp.service", "docker", "foo@bar.service", "a:b.service", "x_y-1.timer"}
	for _, name := range valid {
		if err := validateUnitName(name); err != nil {
			t.Errorf("validateUnitName(%q) = %v, want nil", name, err)
		}
	}
	invalid := []string{"", "-evil.service", "../etc/passwd", "a/b.service", "a b.service", "a;rm.service", "a$(x).service", "..service", strings.Repeat("a", 129)}
	for _, name := range invalid {
		if err := validateUnitName(name); err == nil {
			t.Errorf("validateUnitName(%q) = nil, want error", name)
		}
	}
}

func TestValidateContainerName(t *testing.T) {
	valid := []string{"searxng", "022f0f8c9e36", "my-app_1.2"}
	for _, name := range valid {
		if err := validateContainerName(name); err != nil {
			t.Errorf("validateContainerName(%q) = %v, want nil", name, err)
		}
	}
	invalid := []string{"", "-v", "a/b", "a b", "a;id", "--privileged", strings.Repeat("a", 129)}
	for _, name := range invalid {
		if err := validateContainerName(name); err == nil {
			t.Errorf("validateContainerName(%q) = nil, want error", name)
		}
	}
}

func TestClampLines(t *testing.T) {
	if clampLines(0) != defaultLogLines || clampLines(-5) != defaultLogLines {
		t.Error("nonpositive lines should default")
	}
	if clampLines(9999) != maxLogLines {
		t.Error("lines should cap")
	}
	if clampLines(42) != 42 {
		t.Error("in-range lines unchanged")
	}
}

func TestParseLoadavgMeminfo(t *testing.T) {
	one, five, fifteen, err := parseLoadavg("0.52 0.58 0.59 1/234 5678\n")
	if err != nil || one != 0.52 || five != 0.58 || fifteen != 0.59 {
		t.Fatalf("parseLoadavg = %v %v %v %v", one, five, fifteen, err)
	}
	mem := parseMeminfo("MemTotal:        4048280 kB\nMemAvailable:    3000000 kB\nHugePages_Total:       0\n")
	if mem["MemTotal"] != 4048280*1024 || mem["MemAvailable"] != 3000000*1024 {
		t.Fatalf("parseMeminfo = %v", mem)
	}
}

func TestParseMounts(t *testing.T) {
	mounts := parseMounts("/dev/mmcblk0p2 / ext4 rw 0 0\nproc /proc proc rw 0 0\n/dev/sda1 /mnt/my\\040disk ext4 rw 0 0\n")
	if len(mounts) != 3 || mounts[2].Target != "/mnt/my disk" || !pseudoFS[mounts[1].FSType] {
		t.Fatalf("parseMounts = %+v", mounts)
	}
}

func TestParseProcStat(t *testing.T) {
	// comm with spaces and parens; utime=100 stime=50
	stat := "1234 (my (odd) proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 100 50 0 0 20 0 1 0 999"
	pid, ppid, comm, ticks, err := parseProcStat(stat)
	if err != nil || pid != 1234 || ppid != 1 || comm != "my (odd) proc" || ticks != 150 {
		t.Fatalf("parseProcStat = %d %d %q %d %v", pid, ppid, comm, ticks, err)
	}
}

func TestParseProcNetTCP(t *testing.T) {
	data := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 12345 1 0000000000000000 100 0 0 10 0\n" +
		"   1: 0100007F:0050 0200007F:C350 01 00000000:00000000 00:00000000 00000000  1001        0 12346 1 0000000000000000 100 0 0 10 0\n"
	got := parseProcNetTCP(data, false)
	if len(got) != 1 || got[0] != "127.0.0.1:8080" {
		t.Fatalf("parseProcNetTCP = %v", got)
	}
	v6 := "  sl  local_address                         remote_address                        st\n" +
		"   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A\n"
	got6 := parseProcNetTCP(v6, true)
	if len(got6) != 1 || got6[0] != "[0:0:0:0:0:0:0:1]:8080" {
		t.Fatalf("parseProcNetTCP v6 = %v", got6)
	}
}

func TestParseShowOutput(t *testing.T) {
	fields := parseShowOutput("ActiveState=active\nSubState=running\nExecMainPID=758630\nDescription=Has = sign\n")
	if fields["ActiveState"] != "active" || fields["ExecMainPID"] != "758630" || fields["Description"] != "Has = sign" {
		t.Fatalf("parseShowOutput = %v", fields)
	}
}

func TestParseDockerJSONLines(t *testing.T) {
	data := "{\"ID\":\"abc\",\"Names\":\"web\",\"Image\":\"nginx\",\"Labels\":\"secret=1\"}\nnot json\n{\"ID\":\"def\",\"Names\":\"db\"}\n"
	rows := parseDockerJSONLines(data, []string{"ID", "Names", "Image"}, 50)
	if len(rows) != 2 || rows[0]["Names"] != "web" || rows[1]["ID"] != "def" {
		t.Fatalf("parseDockerJSONLines = %v", rows)
	}
	if _, leaked := rows[0]["Labels"]; leaked {
		t.Fatal("unlisted field leaked")
	}
}

func TestSplitLogLines(t *testing.T) {
	lines := splitLogLines("a\nb\nc\n", 2)
	if len(lines) != 2 || lines[0] != "b" || lines[1] != "c" {
		t.Fatalf("splitLogLines = %v", lines)
	}
	if got := splitLogLines("", 10); len(got) != 0 {
		t.Fatalf("splitLogLines empty = %v", got)
	}
}
