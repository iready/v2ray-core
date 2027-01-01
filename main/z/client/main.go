package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	goruntime "runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/applog"
	"github.com/v2fly/v2ray-core/v5/main/z/connlog"
	"github.com/v2fly/v2ray-core/v5/main/z/domainreq"
	"github.com/v2fly/v2ray-core/v5/main/z/localadmin"
	"github.com/v2fly/v2ray-core/v5/main/z/localconfig"
	"github.com/v2fly/v2ray-core/v5/main/z/menubar"
	"github.com/v2fly/v2ray-core/v5/main/z/mitmctl"
	"github.com/v2fly/v2ray-core/v5/main/z/notify"
	pb "github.com/v2fly/v2ray-core/v5/main/z/proto"
	"github.com/v2fly/v2ray-core/v5/main/z/regService"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/sirillm"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
	"github.com/v2fly/v2ray-core/v5/main/z/wire"
)

type localConfigStore struct {
	*localconfig.Manager
}

func (s *localConfigStore) Has() bool { return s.Manager.HasConfig() }

func (s *localConfigStore) Load() (*pb.SaveConf, error) {
	return s.Manager.LoadConfig()
}

func (s *localConfigStore) Save(c *pb.GetConfigRes, token string) {
	if err := s.Manager.SaveConfig(c, token); err != nil {
		log.Printf("保存本地配置失败: %v", err)
	}
}

type runtime struct {
	store         *localConfigStore
	adminStore    *localadmin.Store
	agentCfg      localadmin.AgentConfig
	adminPort     int
	rs            *rocket.RS
	ctx           context.Context
	cancel        context.CancelFunc
	mu            sync.Mutex
	agentCancel   context.CancelFunc
	agentDone     chan struct{}
	exitRequested chan string
	exiting       bool
}

func main() {
	store := &localConfigStore{Manager: localconfig.NewManager()}
	adminStore := localadmin.NewStore()

	regToken := flag.String("reg", "", "注册模式 token（一次性安装）")
	addrFlag := flag.String("addr", "", "Rocket WebSocket 地址，如 127.0.0.1:49915/rpc 或 ws://host/rpc")
	adminPort := flag.Int("admin-port", 19527, "本地配置后台端口")
	adminMode := flag.String("admin", "on", "本地后台: on | off")
	installAutostart := flag.Bool("install-autostart", false, "注册提权登录自启（macOS LaunchDaemon / Windows 提权计划任务）")
	uninstallAutostart := flag.Bool("uninstall-autostart", false, "取消登录自启")
	dumpConfig := flag.Bool("dump-config", false, "打印服务端下发的 v2fly 配置后退出")
	dumpConfigView := flag.String("dump-config-view", "all", "与 -dump-config 联用：all | merged | raw | <实例key> | <key>:merged")
	relaunchWait := flag.Int("relaunch-wait", 0, "内部：等该 PID 退出后再继续")
	noBrowser := flag.Bool("no-browser", false, "禁止启动时自动打开浏览器")
	menubarMode := flag.Bool("menubar", false, "以 macOS 菜单栏状态图标模式运行")
	pprofAddr := flag.String("pprof", "", "诊断用 pprof 监听地址，如 127.0.0.1:6060；默认关闭")
	flag.Parse()

	if *menubarMode {
		if err := menubar.Run(*adminPort); err != nil {
			log.Fatal(err)
		}
		return
	}

	if dir, err := applog.Start(); err != nil {
		log.Printf("日志落盘失败: %v", err)
	} else {
		log.Printf("rocket 启动 session=%d-%d pid=%d build=%s 日志目录 %s", os.Getpid(), time.Now().UnixNano(), os.Getpid(), localadmin.ClientBuild, dir)
	}

	if *relaunchWait > 0 {
		if err := localadmin.WaitRelaunch(*relaunchWait); err != nil {
			log.Printf("重启等待失败: %v", err)
			return
		}
	}

	if *pprofAddr != "" {
		go func() {
			log.Printf("pprof 监听 http://%s/debug/pprof/", *pprofAddr)
			if err := http.ListenAndServe(*pprofAddr, nil); err != nil {
				log.Printf("pprof 退出: %v", err)
			}
		}()
	}

	if *dumpConfig {
		if err := runDumpConfig(adminStore, *dumpConfigView); err != nil {
			log.Fatal(err)
		}
		return
	}

	if *installAutostart {
		if err := regService.InstallAutoStart(); err != nil {
			log.Fatal(err)
		}
		log.Printf("已注册提权登录自启（macOS LaunchDaemon / Windows 提权计划任务）")
		return
	}

	if *uninstallAutostart {
		if err := regService.UninstallAutoStart(); err != nil {
			log.Fatal(err)
		}
		log.Printf("已取消登录自启")
		return
	}

	// Windows：未提权但已装计划任务 → 经任务以最高权限拉起自己后退出。
	if goruntime.GOOS == "windows" && !tunctl.IsElevated() && regService.AutoStartInstalled() {
		if err := regService.RunAutoStart(); err != nil {
			log.Printf("提权自启任务运行失败: %v（将以普通权限继续，TUN 可能不可用）", err)
		} else {
			log.Printf("已通过计划任务提权启动，本进程退出")
			if shouldAutoOpenBrowser(*noBrowser, *adminMode) {
				openBrowser(fmt.Sprintf("http://127.0.0.1:%d", *adminPort))
			}
			return
		}
	}

	// Windows 专属：按配置优先级（默认 High）启动并关闭 EcoQoS，防止满载时 TUN/DNS 被饿死。
	if goruntime.GOOS == "windows" {
		want := adminStore.LoadProcessPriority()
		prev, cur, ecoDisabled, prioErr := tunctl.ApplyProcessPriority(want)
		if prioErr != nil {
			log.Printf("windows 进程优先级提升失败 (%s -> %s): %v", prev, cur, prioErr)
		} else {
			log.Printf("windows 进程优先级已调整: %s -> %s (ecoqos_disabled=%t)", prev, cur, ecoDisabled)
		}
	}

	agentCfg, err := adminStore.Load()
	if err != nil {
		log.Fatalf("读取 agent.json: %v", err)
	}
	if agentCfg.EffectiveMode() != "local" {
		if fixed, ok := rvstore.EnsureBuildRocketURL(agentCfg); ok {
			agentCfg = fixed
			if err := adminStore.Save(agentCfg); err != nil {
				log.Printf("已改用编译默认控制面地址，但保存 agent.json 失败: %v", err)
			} else {
				log.Printf("控制面地址已迁移为 %s（原 agent 里可能是旧公网地址）", agentCfg.ResolvedAddr())
			}
		}
		if fixed, ok := rvstore.EnsureMTLSForWSS(agentCfg); ok {
			agentCfg = fixed
			if err := adminStore.Save(agentCfg); err != nil {
				log.Printf("已修正 wss mTLS 为 embed，但保存 agent.json 失败: %v", err)
			}
		}
	}
	agentCfg = applyAddrFlag(agentCfg, *addrFlag)
	if agentCfg.EffectiveMode() != "local" && wire.IsWSS(agentCfg.ResolvedAddr()) {
		if fixed, ok := rvstore.EnsureMTLSForWSS(agentCfg); ok {
			agentCfg = fixed
		}
	}
	if file, err := adminStore.RVStore().Load(); err == nil {
		tunctl.SetUserDisabled(!file.Tun.Use)
	}

	registered := false
	if *regToken != "" {
		if err := runRegistration(store, adminStore, agentCfg, *regToken); err != nil {
			log.Fatal(err)
		}
		if !regService.InContainer() {
			return // 宿主机：regService 已由 systemd 拉起新进程
		}
		registered = true
		agentCfg, err = adminStore.Load()
		if err != nil {
			log.Fatalf("读取 agent.json: %v", err)
		}
		agentCfg = applyAddrFlag(agentCfg, *addrFlag)
	}

	if !registered {
		_, err := adminStore.RVStore().Load()
		if err != nil {
			log.Fatalf("读取 agent.json: %v", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rt := &runtime{
		store:         store,
		adminStore:    adminStore,
		agentCfg:      agentCfg,
		adminPort:     *adminPort,
		ctx:           ctx,
		cancel:        cancel,
		exitRequested: make(chan string, 1),
	}

	setupSignal(rt)
	go rt.logPerformance(ctx)

	if file, loadErr := adminStore.RVStore().Load(); loadErr == nil {
		if pid, port, ok := localadmin.ExistingInstance(file.Runtime, *adminPort); ok {
			if !regService.ManagedByLaunchAgent() {
				msg := fmt.Sprintf("已有实例 PID=%d · 后台 http://127.0.0.1:%d\n本进程退出，请先关掉旧进程再启动", pid, port)
				log.Print(msg)
				notify.Info("Rocket 已在运行", msg)
				if shouldAutoOpenBrowser(*noBrowser, *adminMode) {
					openBrowser(fmt.Sprintf("http://127.0.0.1:%d", port))
				}
				return
			}
			// KeepAlive 会在退出后 10s 再拉起，直接退出就是每 10s 一条通知；在这里等旧实例退出后接管。
			log.Printf("已有实例 PID=%d · 后台 http://127.0.0.1:%d，等待其退出后接管", pid, port)
			waitRT := file.Runtime
			for ok {
				select {
				case reason := <-rt.exitRequested:
					log.Printf("phase=shutdown reason=%q result=before_start", reason)
					return
				case <-time.After(2 * time.Second):
				}
				if latest, reloadErr := adminStore.RVStore().Load(); reloadErr != nil {
					log.Printf("等待旧实例退出期间读取 agent.json 失败，继续以 PID=%d 判定: %v", waitRT.PID, reloadErr)
				} else if latest.Runtime.PID > 0 {
					waitRT = latest.Runtime
				}
				_, _, ok = localadmin.ExistingInstance(waitRT, *adminPort)
			}
		}
	}

	// Never clear DNS belonging to an already-running instance.
	if err := tunctl.RepairStaleSystemDNS(); err != nil {
		log.Printf("修复残留 TUN DNS: %v", err)
	}

	if *adminMode != "off" {
		port, ln, err := localadmin.AllocateAdminPort("127.0.0.1", *adminPort, 5)
		if err != nil {
			log.Fatalf("绑定本地后台端口失败: %v", err)
		}
		rt.adminPort = port
		connlog.SetSnapshot(func() (string, string) {
			return localadmin.CaptureContext(adminStore, rt.getRS())
		})
		if err := adminStore.SaveRuntime(rvstore.NewRuntimeRecord(os.Getpid(), port)); err != nil {
			log.Fatalf("写入 runtime 失败: %v", err)
		}
		srv := localadmin.NewServer(ln, port, adminStore, localadmin.Hooks{
			GetRS:           rt.getRS,
			GetConfig:       rt.getAgentConfig,
			OnSave:          rt.onConfigSaved,
			OnReconnect:     rt.onReconnect,
			OnRebootstrap:   rt.rebootstrap,
			OnReloadLocal:   rt.reloadLocalProfile,
			RequestShutdown: rt.requestShutdown,
		})
		go func() {
			if err := srv.Serve(); err != nil {
				log.Printf("本地后台退出: %v", err)
			}
		}()
		if file, err := adminStore.RVStore().Load(); err == nil {
			sirillm.Default().SetSaveCallback(func(p rvstore.SiriLLMProfile) error {
				if err := adminStore.RVStore().SaveSiriLLMProfile(p); err != nil {
					return err
				}
				return mitmctl.Default().ApplySiriLLM(p)
			})
			sirillm.Default().Apply(file.SiriLLM)
			if err := mitmctl.Default().Apply(file.Mitm); err != nil {
				log.Printf("MITM 启动失败: %v", err)
			}
		}
	}

	if agentCfg.IsComplete() {
		log.Printf("wire 控制面: %s · tls.mode=%s", agentCfg.ResolvedAddr(), agentCfg.TLS.Mode)
		if err := rt.startAgent(); err != nil {
			log.Printf("agent 启动失败（可在本地后台修改配置）: %v", err)
		}
	} else {
		msg := fmt.Sprintf("本地后台已就绪，请打开 http://127.0.0.1:%d 完成设置", rt.adminPort)
		log.Print(msg)
		notify.Info("Rocket", msg)
		if shouldAutoOpenBrowser(*noBrowser, *adminMode) {
			openBrowser(fmt.Sprintf("http://127.0.0.1:%d", rt.adminPort))
		}
	}
	log.Printf("rocket 运行中 · 本地后台 http://127.0.0.1:%d · 按 Ctrl+C 退出", rt.adminPort)
	tunctl.StartWakeWatch(rt.ctx, rt.onSystemWake)

	reason := <-rt.exitRequested
	rt.shutdown(reason)
	if reason == "admin_restart" && regService.ManagedByLaunchAgent() {
		// LaunchDaemon KeepAlive(SuccessfulExit=false) 下用非 0 退出码触发 launchd 重拉，
		// 而 admin_stop 正常退出码 0 保持停止。
		os.Exit(75)
	}
}

func (rt *runtime) onSystemWake(slept time.Duration) {
	log.Printf("phase=system_wake slept=%s", slept.Round(time.Second))
	if rt.getAgentConfig().EffectiveMode() == "local" {
		return
	}
	rs := rt.getRS()
	if rs == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(rt.ctx, 15*time.Second)
		defer cancel()
		if _, err := rs.Reconnect(ctx); err != nil {
			log.Printf("phase=system_wake_reconnect err=%v", err)
		} else {
			log.Printf("phase=system_wake_reconnect result=ok")
		}
	}()
}

func (rt *runtime) refreshSnapshot() {
	connlog.SetSnapshot(func() (string, string) { return localadmin.CaptureContext(rt.adminStore, rt.getRS()) })
}

func (rt *runtime) getRS() *rocket.RS {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.rs
}

func (rt *runtime) getAgentConfig() localadmin.AgentConfig {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.agentCfg
}

func (rt *runtime) tunProfileLoader() rvstore.TunProfile {
	file, err := rt.adminStore.RVStore().Load()
	if err != nil {
		return rvstore.DefaultTunProfile()
	}
	return file.Tun
}

func (rt *runtime) logProfileLoader() rvstore.LogProfile {
	file, err := rt.adminStore.RVStore().Load()
	if err != nil {
		return rvstore.DefaultLogProfile()
	}
	return file.LogProfile
}

func buildLocalConfigRes(raw string) *pb.GetConfigRes {
	return &pb.GetConfigRes{
		Version: 1,
		Config: []*pb.ConfigItem{
			{Key: "local", Config: raw, Version: 1},
		},
	}
}

func (rt *runtime) newRS(cfg localadmin.AgentConfig) (*rocket.RS, error) {
	var tls *wire.TLSConfig
	if cfg.EffectiveMode() != "local" {
		var err error
		tls, err = cfg.WireTLS()
		if err != nil {
			return nil, err
		}
	}
	return &rocket.RS{
		Address:        cfg.ResolvedAddr(),
		Token:          cfg.Token,
		Sign:           cfg.Sign,
		WireTLS:        tls,
		Servers:        make(map[string]*rocket.ServerInstance),
		Context:        rt.ctx,
		TunProfileFunc: rt.tunProfileLoader,
		LogProfileFunc: rt.logProfileLoader,
		OnStateChange:  rt.refreshSnapshot,
	}, nil
}

func (rt *runtime) stopAgentLoop() {
	rt.mu.Lock()
	cancel := rt.agentCancel
	done := rt.agentDone
	rt.agentCancel = nil
	rt.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (rt *runtime) onConfigSaved(cfg localadmin.AgentConfig) error {
	rt.mu.Lock()
	if rt.exiting {
		rt.mu.Unlock()
		return fmt.Errorf("agent stopping")
	}
	prevMode := rt.agentCfg.EffectiveMode()
	rt.agentCfg = cfg
	rs := rt.rs
	running := rt.agentDone != nil
	rt.mu.Unlock()

	if cfg.EffectiveMode() == "local" {
		rt.stopAgentLoop()
		if rs == nil {
			newRS, err := rt.newRS(cfg)
			if err != nil {
				return err
			}
			rt.mu.Lock()
			rt.rs = newRS
			rs = newRS
			rt.mu.Unlock()
		} else {
			rs.DisconnectWire()
			rs.TunProfileFunc = rt.tunProfileLoader
			rs.LogProfileFunc = rt.logProfileLoader
		}
		if strings.TrimSpace(cfg.LocalConfig) == "" {
			rs.StopAllServers()
			return nil
		}
		if err := rs.RebuildConfig(buildLocalConfigRes(cfg.LocalConfig)); err != nil {
			return err
		}
		return rt.startAgentWithOptions(true)
	}

	tls, err := cfg.WireTLS()
	if err != nil {
		return err
	}
	if prevMode == "local" && running {
		rt.stopAgentLoop()
		running = false
	}
	if rs == nil {
		newRS, err := rt.newRS(cfg)
		if err != nil {
			return err
		}
		rt.mu.Lock()
		rt.rs = newRS
		rt.mu.Unlock()
	} else {
		rs.ApplyConnection(cfg.ResolvedAddr(), cfg.Token, cfg.Sign, tls)
		rs.TunProfileFunc = rt.tunProfileLoader
		rs.LogProfileFunc = rt.logProfileLoader
	}

	if !cfg.IsComplete() {
		return nil
	}
	if !running {
		return rt.startAgent()
	}
	return rt.rebootstrap()
}

func (rt *runtime) onReconnect() error {
	if rt.getAgentConfig().EffectiveMode() == "local" {
		return rt.rebootstrap()
	}
	rt.mu.Lock()
	rs := rt.rs
	rt.mu.Unlock()
	if rs == nil {
		return fmt.Errorf("agent 未配置")
	}
	ctx, cancel := context.WithTimeout(rt.ctx, 30*time.Second)
	defer cancel()
	_, err := rs.Reconnect(ctx)
	return err
}

func (rt *runtime) startAgent() error {
	return rt.startAgentWithOptions(false)
}

func (rt *runtime) startAgentWithOptions(skipInitialLocalApply bool) error {
	rt.mu.Lock()
	if rt.exiting {
		rt.mu.Unlock()
		return fmt.Errorf("agent stopping")
	}
	if rt.agentDone != nil {
		rt.mu.Unlock()
		return nil
	}
	cfg := rt.agentCfg
	if rt.rs == nil {
		rs, err := rt.newRS(cfg)
		if err != nil {
			rt.mu.Unlock()
			notify.Info("Rocket 启动失败", err.Error())
			return err
		}
		rt.rs = rs
	}
	rs := rt.rs
	agentCtx, agentCancel := context.WithCancel(rt.ctx)
	rt.agentCancel = agentCancel
	done := make(chan struct{})
	rt.agentDone = done
	rt.mu.Unlock()

	go func() {
		defer func() {
			agentCancel()
			rt.mu.Lock()
			if rt.agentDone == done {
				rt.agentDone = nil
				rt.agentCancel = nil
			}
			rt.mu.Unlock()
			close(done)
		}()
		defer applog.Recover("agent")
		if err := rt.runAgentLoop(agentCtx, rs, skipInitialLocalApply); err != nil {
			log.Printf("agent 退出: %v", err)
		}
	}()
	return nil
}

func (rt *runtime) runAgentLoop(agentCtx context.Context, rs *rocket.RS, skipInitialLocalApply bool) error {
	if cfg := rt.getAgentConfig(); cfg.EffectiveMode() == "local" {
		if !skipInitialLocalApply {
			if err := startServersWithRetry(agentCtx, rs, buildLocalConfigRes(cfg.LocalConfig)); err != nil {
				notify.Info("Rocket 本地模式启动失败", err.Error())
				return err
			}
		}
		notify.Info("Rocket 已启动（本地模式）", fmt.Sprintf("本地后台 http://127.0.0.1:%d", rt.adminPort))
		go func() {
			defer applog.Recover("tun 恢复")
			rs.RunTUNRecoveryLoop(agentCtx)
		}()
		<-agentCtx.Done()
		return nil
	}

	serverCfg, err := bootstrapConfig(agentCtx, rs, rt.store)
	if err != nil {
		notify.Info("Rocket 启动失败", err.Error())
		return err
	}
	if err := startServersWithRetry(agentCtx, rs, serverCfg); err != nil {
		notify.Info("Rocket 启动失败", err.Error())
		return err
	}
	notify.Info("Rocket 已启动", fmt.Sprintf("本地后台 http://127.0.0.1:%d", rt.adminPort))
	go func() {
		defer applog.Recover("tun 恢复")
		rs.RunTUNRecoveryLoop(agentCtx)
	}()
	rs.RunAgent(agentCtx, rocket.AgentHooks{
		OnConfig: func(c *pb.GetConfigRes) {
			reloaded, err := rs.ReloadConfig(c)
			if err != nil {
				log.Printf("配置热更新失败: %v", err)
				return
			}
			if !reloaded {
				return
			}
			rt.store.Save(c, rs.Token)
			log.Println("配置热更新完成")
		},
		OnExecute: func(cmds []*pb.Execute) {
			if len(cmds) == 0 {
				return
			}
			log.Printf("收到 %d 条远程命令", len(cmds))
			rs.Execute(agentCtx, cmds)
		},
		OnDomainRouteStatus: func(p wire.DomainRouteStatusPush) {
			if err := domainreq.ApplyStatusPush(p.RequestID, p.ClientReqID, p.Status, p.RejectReason, p.Added, p.Skipped, p.RouteNames); err != nil {
				log.Printf("更新域名申请状态失败: %v", err)
			}
		},
		OnHTTPFetch: func(req wire.HTTPFetchPush) {
			res := rocket.DoHTTPFetch(agentCtx, rs, req)
			client := rs.WireClient()
			if client == nil {
				return
			}
			ctx, cancel := context.WithTimeout(agentCtx, 20*time.Second)
			defer cancel()
			if err := client.UploadHTTPResult(ctx, res); err != nil {
				log.Printf("回传抓取结果失败: %v", err)
			}
		},
		OnWireReady: func() {
			ctx, cancel := context.WithTimeout(agentCtx, 30*time.Second)
			defer cancel()
			if n, err := domainreq.FlushPending(ctx, rs); n > 0 || err != nil {
				log.Printf("同步域名录入申请: flushed=%d err=%v", n, err)
			}
		},
	})
	return nil
}

func (rt *runtime) reloadLocalProfile() error {
	cfg := rt.getAgentConfig()
	rt.mu.Lock()
	rs := rt.rs
	rt.mu.Unlock()
	if rs == nil {
		return fmt.Errorf("agent 未初始化")
	}
	if cfg.EffectiveMode() == "local" {
		if strings.TrimSpace(cfg.LocalConfig) == "" {
			return fmt.Errorf("本地配置为空，请先到「运行配置」填写 v2fly JSON")
		}
		return rs.RebuildConfig(buildLocalConfigRes(cfg.LocalConfig))
	}
	// 开/关 TUN 或改本地日志覆盖只影响本地配置组装，优先复用已生效/缓存的服务端配置，
	// 不强行断开并重连控制面（控制面暂不可达或网络波动时也不阻塞本地 TUN 切换）。
	if cur := rs.LatestConfig(); isValidConfig(cur) {
		return rs.RebuildConfig(cur)
	}
	if rt.store.Has() {
		if local, err := rt.store.Load(); err == nil && isValidConfig(local.Config) {
			return rs.RebuildConfig(local.Config)
		}
	}
	return rt.rebootstrap()
}

func (rt *runtime) rebootstrap() error {
	cfg := rt.getAgentConfig()
	rt.mu.Lock()
	rs := rt.rs
	rt.mu.Unlock()
	if rs == nil {
		return fmt.Errorf("agent 未初始化")
	}
	if cfg.EffectiveMode() == "local" {
		if strings.TrimSpace(cfg.LocalConfig) == "" {
			return fmt.Errorf("本地配置为空，请先到「运行配置」填写 v2fly JSON")
		}
		return rs.RebuildConfig(buildLocalConfigRes(cfg.LocalConfig))
	}

	ctx, cancel := context.WithTimeout(rt.ctx, 45*time.Second)
	defer cancel()

	// 先 hello，拿到配置后再停旧启新。控制面重连不暂停本地劫持。
	serverCfg, err := rs.Reconnect(ctx)
	if err != nil {
		return err
	}
	rt.store.Save(serverCfg, rs.Token)
	return rs.RebuildConfig(serverCfg)
}

func isValidConfig(c *pb.GetConfigRes) bool {
	if c == nil || (c.R != nil && c.R.Code != pb.Code_OK) || len(c.Config) == 0 {
		return false
	}
	for _, item := range c.Config {
		if item.Key == "" || item.Config == "" {
			return false
		}
	}
	return true
}

func bootstrapConfig(ctx context.Context, rs *rocket.RS, store *localConfigStore) (*pb.GetConfigRes, error) {
	helloCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	remote, err := rs.ConnectHello(helloCtx)
	cancel()
	if err == nil && isValidConfig(remote) {
		store.Save(remote, rs.Token)
		return remote, nil
	}
	if err != nil {
		log.Printf("wire hello 失败: %v", err)
		rs.DisconnectWire()
	}
	if store.Has() {
		local, loadErr := store.Load()
		if loadErr == nil && isValidConfig(local.Config) {
			log.Printf("使用本地缓存配置 (token_version=%d)", local.Config.Version)
			return local.Config, nil
		}
	}
	if err != nil {
		remote, err = rs.ConnectHelloRetry(ctx, 15*time.Second)
		if err != nil {
			return nil, err
		}
		store.Save(remote, rs.Token)
		return remote, nil
	}
	return nil, fmt.Errorf("无可用配置")
}

func startServers(rs *rocket.RS, c *pb.GetConfigRes) error { return rs.RebuildConfig(c) }

func startServersWithRetry(ctx context.Context, rs *rocket.RS, cfg *pb.GetConfigRes) error {
	const total = 2 * time.Minute
	deadline := time.Now().Add(total)
	backoff := 3 * time.Second
	var lastErr error
	for {
		lastErr = startServers(rs, cfg)
		if lastErr == nil {
			return nil
		}
		if !isRetryableStartError(lastErr) {
			return lastErr
		}
		if time.Now().After(deadline) {
			return lastErr
		}
		log.Printf("实例启动失败，%v 后重试: %v", backoff, lastErr)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff += 2 * time.Second
		}
	}
}

func isRetryableStartError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "proxy_list empty"):
		return false
	case strings.Contains(msg, "no valid server"):
		return false
	case strings.Contains(msg, "no config items"):
		return false
	default:
		return true
	}
}

func applyAddrFlag(cfg localadmin.AgentConfig, addr string) localadmin.AgentConfig {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return cfg
	}
	url := wire.NormalizeWSURL(addr)
	if wire.IsWSS(url) {
		if fixed, ok := rvstore.EnsureMTLSForWSS(cfg); ok {
			cfg = fixed
		}
	}
	if cfg.Active == "" {
		cfg.Active = "cli"
	}
	for i, p := range cfg.Presets {
		if p.Name == cfg.Active {
			cfg.Presets[i].URL = url
			return cfg
		}
	}
	cfg.Presets = append(cfg.Presets, rvstore.AddressPreset{Name: cfg.Active, URL: url})
	return cfg
}

func runRegistration(store *localConfigStore, adminStore *localadmin.Store, agentCfg localadmin.AgentConfig, regToken string) error {
	log.Printf("注册模式 token=%s", regToken)
	addr := agentCfg.ResolvedAddr()
	if addr == "" {
		agentCfg = localadmin.DefaultConfig()
		addr = agentCfg.ResolvedAddr()
	}
	tls, err := agentCfg.WireTLS()
	if err != nil {
		return err
	}
	rs := &rocket.RS{
		Address: addr,
		Token:   regToken,
		Sign:    agentCfg.Sign,
		WireTLS: tls,
		Servers: make(map[string]*rocket.ServerInstance),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	serverCfg, err := rs.ConnectHello(ctx)
	if err != nil {
		regService.WriteToFile()
		return fmt.Errorf("获取配置: %w", err)
	}
	if agentCfg.ResolvedAddr() == "" {
		agentCfg = localadmin.DefaultConfig()
	}
	agentCfg.Token = regToken
	if fixed, ok := rvstore.EnsureMTLSForWSS(agentCfg); ok {
		agentCfg = fixed
	}
	if err := adminStore.Save(agentCfg); err != nil {
		return fmt.Errorf("保存连接配置: %w", err)
	}
	store.Save(serverCfg, regToken)
	regService.WriteToFile()
	log.Println("注册完成")
	return nil
}

func runDumpConfig(adminStore *localadmin.Store, arg string) error {
	cached, err := adminStore.RVStore().LoadConfigCache()
	if err != nil {
		return fmt.Errorf("读取缓存配置: %w", err)
	}
	if cached == nil || cached.Config == nil {
		return fmt.Errorf("本地无服务端配置缓存，请先启动 rocket 并成功连接")
	}
	file, err := adminStore.RVStore().Load()
	if err != nil {
		return fmt.Errorf("读取 agent.json: %w", err)
	}

	arg = strings.TrimSpace(arg)
	includeRaw := true
	includeMerged := true
	mergedOnly := false
	keyFilter := ""

	switch strings.ToLower(arg) {
	case "", "all":
		// 默认：全部实例，raw + merged
	case "merged":
		includeRaw = false
		includeMerged = true
		mergedOnly = true
	case "raw":
		includeMerged = false
	default:
		if strings.HasSuffix(strings.ToLower(arg), ":merged") {
			keyFilter = strings.TrimSuffix(arg, ":merged")
			keyFilter = strings.TrimSuffix(keyFilter, ":MERGED")
			includeRaw = false
			includeMerged = true
			mergedOnly = true
		} else if strings.HasSuffix(strings.ToLower(arg), ":raw") {
			keyFilter = arg[:len(arg)-4]
			includeMerged = false
		} else {
			keyFilter = arg
			includeMerged = false
		}
	}

	dump, err := rocket.BuildServerConfigDump(cached.Config, file.Tun, file.LogProfile, includeRaw, includeMerged, keyFilter, mergedOnly)
	if err != nil {
		return err
	}
	_, _ = fmt.Print(rocket.FormatServerConfigDump(dump, mergedOnly))
	return nil
}

func setupSignal(rt *runtime) {
	signal.Ignore(syscall.SIGHUP)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-ch
		rt.requestShutdown(fmt.Sprintf("signal:%v", sig))
	}()
}
