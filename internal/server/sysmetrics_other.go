//go:build !linux

package server

// sysDashboardMetrics 非 Linux 平台没有 /proc，返回与原版默认结构一致的零值。
func sysDashboardMetrics() map[string]any {
	return map[string]any{
		"cpu": 0, "disk": 0, "load": `{"load1":0,"load5":0,"load15":0}`,
		"virtual_mem": 0, "swap_mem": 0, "tcp": 0, "io_recv": 0, "io_send": 0,
	}
}
