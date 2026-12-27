//go:build linux

package server

import (
	"encoding/json"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type loadAvgOut struct {
	Load1  float64 `json:"load1"`
	Load5  float64 `json:"load5"`
	Load15 float64 `json:"load15"`
}

var ioRateMu sync.Mutex
var ioLastBytes uint64
var ioLastTime time.Time

// sysDashboardMetrics 采集 Dashboard.Info 的动态系统指标（Linux /proc 实现，字段与 Kali 原版对齐）。
func sysDashboardMetrics() map[string]any {
	out := map[string]any{
		"cpu": 0, "disk": 0, "load": `{"load1":0,"load5":0,"load15":0}`,
		"virtual_mem": 0, "swap_mem": 0, "tcp": 0, "io_recv": 0, "io_send": 0,
	}
	// cpu：/proc/stat 自启动以来总占用百分比（四舍五入）
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		lines := strings.SplitN(string(b), "\n", 2)
		f := strings.Fields(lines[0])
		if len(f) >= 5 && f[0] == "cpu" {
			var total, idle float64
			for i, s := range f[1:] {
				v, _ := strconv.ParseFloat(s, 64)
				total += v
				if i == 3 || i == 4 { // idle + iowait
					idle += v
				}
			}
			if total > 0 {
				out["cpu"] = int(math.Round((total - idle) / total * 100))
			}
		}
	}
	// load：/proc/loadavg -> JSON 字符串（与原版相同 key 顺序与 float 格式）
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			l1, _ := strconv.ParseFloat(f[0], 64)
			l5, _ := strconv.ParseFloat(f[1], 64)
			l15, _ := strconv.ParseFloat(f[2], 64)
			if js, err := json.Marshal(loadAvgOut{Load1: l1, Load5: l5, Load15: l15}); err == nil {
				out["load"] = string(js)
			}
		}
	}
	// disk：根分区已用百分比（(blocks-bavail)/blocks，四舍五入）
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Blocks > 0 {
		used := st.Blocks - st.Bavail
		out["disk"] = int(math.Round(float64(used) / float64(st.Blocks) * 100))
	}
	// 内存/swap：/proc/meminfo（gopsutil 风格：used = total - free - buffers - cached - sreclaimable）
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		kv := map[string]float64{}
		for _, ln := range strings.Split(string(b), "\n") {
			parts := strings.SplitN(ln, ":", 2)
			if len(parts) != 2 {
				continue
			}
			fs := strings.Fields(parts[1])
			if len(fs) == 0 {
				continue
			}
			v, _ := strconv.ParseFloat(fs[0], 64)
			kv[parts[0]] = v
		}
		if tot := kv["MemTotal"]; tot > 0 {
			used := tot - kv["MemFree"] - kv["Buffers"] - kv["Cached"] - kv["SReclaimable"]
			if used < 0 {
				used = 0
			}
			out["virtual_mem"] = int(math.Round(used / tot * 100))
		}
		if tot := kv["SwapTotal"]; tot > 0 {
			out["swap_mem"] = int(math.Round((tot - kv["SwapFree"]) / tot * 100))
		}
	}
	// tcp：/proc/net/snmp 的 CurrEstab（与 130 原版实测一致：4）
	if b, err := os.ReadFile("/proc/net/snmp"); err == nil {
		lines := strings.Split(string(b), "\n")
		for i := 0; i+1 < len(lines); i++ {
			if strings.HasPrefix(lines[i], "Tcp:") && strings.Contains(lines[i], "CurrEstab") {
				hdr := strings.Fields(lines[i])
				val := strings.Fields(lines[i+1])
				for j, k := range hdr {
					if k == "CurrEstab" && j < len(val) {
						n, _ := strconv.Atoi(val[j])
						out["tcp"] = n
					}
				}
				break
			}
		}
	}
	// io_recv/io_send：全接口累计字节的每秒速率（首次调用为 0）
	if b, err := os.ReadFile("/proc/net/dev"); err == nil {
		var total uint64
		for _, ln := range strings.Split(string(b), "\n") {
			i := strings.IndexByte(ln, ':')
			if i < 0 {
				continue
			}
			fs := strings.Fields(ln[i+1:])
			if len(fs) >= 9 {
				rx, _ := strconv.ParseUint(fs[0], 10, 64)
				tx, _ := strconv.ParseUint(fs[8], 10, 64)
				total += rx + tx
			}
		}
		now := time.Now()
		ioRateMu.Lock()
		if !ioLastTime.IsZero() && total >= ioLastBytes {
			dt := now.Sub(ioLastTime).Seconds()
			if dt > 0 {
				rate := int(float64(total-ioLastBytes) / dt)
				out["io_recv"] = rate / 2
				out["io_send"] = rate / 2
			}
		}
		ioLastBytes, ioLastTime = total, now
		ioRateMu.Unlock()
	}
	return out
}
