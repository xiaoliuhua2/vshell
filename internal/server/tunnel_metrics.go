package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 隧道流量统计、配额、限速、并发连接限制与多目标轮询/健康检查实现。
// 字段默认值为 0 时不启用限速/配额/连接数上限/健康检查，不改变原有默认行为。

var (
	globalInletFlow  int64
	globalExportFlow int64
)

func addTunnelFlow(t *Tunnel, inlet, export int64) bool {
	atomic.AddInt64(&globalInletFlow, inlet)
	atomic.AddInt64(&globalExportFlow, export)
	if t == nil || t.Flow == nil {
		return false
	}
	t.Flow.mu.Lock()
	t.Flow.InletFlow += inlet
	t.Flow.ExportFlow += export
	cur, lim := t.Flow.InletFlow+t.Flow.ExportFlow, t.Flow.FlowLimit
	t.Flow.mu.Unlock()
	// FlowLimit 单位字节（>0 时启用配额限制）
	return lim > 0 && cur > lim
}

type kbRateLimiter struct {
	mu      sync.Mutex
	rateBps float64
	tokens  float64
	last    time.Time
}

var clientLimiters = struct {
	mu sync.Mutex
	m  map[int]*kbRateLimiter
}{m: map[int]*kbRateLimiter{}}

// limitRate 按 KB/s 令牌桶限速（rateKB<=0 直接放行）。
func limitRate(key int, rateKB int, n int) {
	if rateKB <= 0 || n <= 0 {
		return
	}
	clientLimiters.mu.Lock()
	rl := clientLimiters.m[key]
	bps := float64(rateKB) * 1024.0
	if rl == nil || rl.rateBps != bps {
		rl = &kbRateLimiter{rateBps: bps, tokens: bps * 2, last: time.Now()}
		clientLimiters.m[key] = rl
	}
	clientLimiters.mu.Unlock()

	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(rl.last).Seconds()
	rl.last = now
	rl.tokens += elapsed * rl.rateBps
	burst := rl.rateBps * 2
	if rl.tokens > burst {
		rl.tokens = burst
	}
	rl.tokens -= float64(n)
	if rl.tokens < 0 {
		deficitSec := -rl.tokens / rl.rateBps
		// 分段睡眠防止单次睡太久，期间持锁保证串行速率均匀
		for rem := deficitSec; rem > 0; {
			step := rem
			if step > 0.5 {
				step = 0.5
			}
			time.Sleep(time.Duration(step * float64(time.Second)))
			rem -= step
		}
		rl.last = time.Now()
		rl.tokens = 0
	}
}

func clientRateKB(t *Tunnel) (int, int) {
	if t == nil || t.Client == nil {
		return 0, 0
	}
	return t.Client.Id, t.Client.RateLimit
}

func trackNowConn(t *Tunnel) func() {
	if t == nil || t.Client == nil {
		return func() {}
	}
	atomic.AddInt32(&t.Client.NowConn, 1)
	return func() { atomic.AddInt32(&t.Client.NowConn, -1) }
}

func maxConnExceeded(t *Tunnel) bool {
	if t == nil || t.Client == nil || t.Client.MaxConn <= 0 {
		return false
	}
	return int(atomic.LoadInt32(&t.Client.NowConn)) >= t.Client.MaxConn
}

// nextTargetRoundRobin 解析 TargetArr 或 TargetStr/TargetAddr（支持逗号分隔多个目标），
// 轮询返回下一个可用目标（跳过 HealthRemoveArr 中已被健康检查剔除的目标）。单目标时原样返回。
func nextTargetRoundRobin(t *Tunnel) string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var list []string
	if t.Target != nil && len(t.Target.TargetArr) > 0 {
		list = append(list, t.Target.TargetArr...)
	} else {
		raw := t.TargetAddr
		if raw == "" && t.Target != nil {
			raw = t.Target.TargetStr
		}
		parts := strings.Split(raw, ",")
		if len(parts) <= 1 {
			return strings.TrimSpace(raw)
		}
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				list = append(list, s)
			}
		}
	}
	if len(list) == 0 {
		return t.TargetAddr
	}
	removed := make(map[string]bool, len(t.Health.HealthRemoveArr))
	for _, r := range t.Health.HealthRemoveArr {
		removed[r] = true
	}
	var idx int
	if t.Target != nil {
		idx = t.Target.nowIndex
	}
	start := idx
	for i := 0; i < len(list); i++ {
		cand := list[(start+i)%len(list)]
		if !removed[cand] && cand != "" {
			if t.Target != nil {
				t.Target.nowIndex = (start + i + 1) % len(list)
			}
			return cand
		}
	}
	return list[start%len(list)]
}

func tunnelHealthCheckLoop() {
	for {
		time.Sleep(2 * time.Second)
		if appStore == nil {
			continue
		}
		appStore.mu.RLock()
		tunnels := make([]*Tunnel, 0, len(appStore.Tunnels))
		for _, t := range appStore.Tunnels {
			tunnels = append(tunnels, t)
		}
		appStore.mu.RUnlock()

		now := time.Now().Unix()
		for _, t := range tunnels {
			if t == nil || t.Health.HealthCheckInterval <= 0 {
				continue
			}
			t.Health.mu.Lock()
			due := now >= t.Health.HealthNextTime
			if due {
				interval := int64(t.Health.HealthCheckInterval)
				t.Health.HealthNextTime = now + interval
			}
			t.Health.mu.Unlock()
			if !due {
				continue
			}
			go runTunnelHealthProbe(t)
		}
	}
}

func runTunnelHealthProbe(t *Tunnel) {
	target := t.Health.HealthCheckTarget
	if target == "" {
		target = nextTargetRoundRobin(t)
	}
	if target == "" {
		return
	}
	toSec := t.Health.HealthCheckTimeout
	if toSec <= 0 {
		toSec = 3
	}
	if toSec > 120 {
		toSec = 30
	}
	timeout := time.Duration(toSec) * time.Second
	ok := false

	if strings.EqualFold(t.Health.HealthCheckType, "http") || t.Health.HttpHealthUrl != "" {
		urlStr := t.Health.HttpHealthUrl
		if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
			urlStr = "http://" + target + urlStr
		}
		tr := &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		}
		cl := &http.Client{Transport: tr, Timeout: timeout}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
		if err == nil {
			resp, derr := cl.Do(req)
			if derr == nil {
				_ = resp.Body.Close()
				ok = resp.StatusCode >= 200 && resp.StatusCode < 500
			}
		}
		cancel()
	} else {
		conn, err := net.DialTimeout("tcp", target, timeout)
		if err == nil {
			_ = conn.Close()
			ok = true
		}
	}

	maxFail := t.Health.HealthMaxFail
	if maxFail <= 0 {
		maxFail = 3
	}
	t.Health.mu.Lock()
	if t.Health.HealthMap == nil {
		t.Health.HealthMap = make(map[string]int)
	}
	if ok {
		t.Health.HealthMap[target] = 0
		for i, r := range t.Health.HealthRemoveArr {
			if r == target {
				t.Health.HealthRemoveArr = append(t.Health.HealthRemoveArr[:i], t.Health.HealthRemoveArr[i+1:]...)
				break
			}
		}
	} else {
		t.Health.HealthMap[target]++
		if t.Health.HealthMap[target] >= maxFail {
			found := false
			for _, r := range t.Health.HealthRemoveArr {
				if r == target {
					found = true
					break
				}
			}
			if !found {
				t.Health.HealthRemoveArr = append(t.Health.HealthRemoveArr, target)
			}
		}
	}
	t.Health.mu.Unlock()
}

var _ = errors.New
