package server

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"
)

// appCfg 是全局配置（原程序里是 beego 的 config，dat_1e355e10）。
var appCfg *Config

// appStore 是持久化存储（默认 SQLite db/data.db，替代原程序 C6lx6v7t 管理器；*.json 走旧 JSON 模式）。
var appStore *Store

func Main() {
	addr := flag.String("addr", "", "listen address (default <web_ip>:<web_port> from conf, fallback :8084)")
	conf := flag.String("conf", "conf/setting.conf", "path to setting.conf (optional; defaults apply if missing)")
	webDir := flag.String("web", "", "serve frontend from this directory instead of embedded web/")
	dataPath := flag.String("data", "db/data.db", "SQLite state db (or *.json for legacy JSON state file)")
	assets := flag.String("assets", "", "directory of assets (default: auto-detect own_assets first, fallback assets/embed_fs)")
	flag.Parse()
	if *assets != "" {
		assetsDir = *assets
	} else if st, err := os.Stat("own_assets/stageless"); err == nil && st.IsDir() {
		assetsDir = "own_assets"
	} else {
		assetsDir = "assets/embed_fs"
	}

	appCfg = loadConfig(*conf)
	initAuth(appCfg)
	appStore = newStore(*dataPath)
	startP2PCoordinator()
	go tunnelHealthCheckLoop()

	a, err := newApp(*webDir)
	if err != nil {
		log.Fatalf("init web: %v", err)
	}
	listen := *addr
	if listen == "" {
		ip, port := appCfg.WebIP, appCfg.WebPort
		if ip == "" || ip == "0.0.0.0" {
			ip = ""
		}
		listen = ip + ":" + port
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           logRequests(a),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("vshell-rebuild listening on %s (routes=%d, web=%s, user=%s)", listen, len(routeTable), srcOf(*webDir), appCfg.WebUsername)
	var serveErr error
	if appCfg.WebOpenSSL {
		// 原版 web_open_ssl=true：用 web_cert_file / web_key_file（相对 cwd）做 TLS；
		// 缺文件/证书无效时原版打印 beego 风格 [E] 行并以 0 退出（130 实测），这里保持同样行为。
		serveErr = srv.ListenAndServeTLS(appCfg.WebCertFile, appCfg.WebKeyFile)
	} else {
		serveErr = srv.ListenAndServe()
	}
	if serveErr != nil {
		if serveErr == http.ErrServerClosed {
			return
		}
		fmt.Fprintf(os.Stderr, "%s [E]  %v\n", time.Now().Format("2006/01/02 15:04:05.000"), serveErr)
	}
}

func srcOf(webDir string) string {
	if webDir != "" {
		return "disk:" + webDir
	}
	return "embedded"
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}
