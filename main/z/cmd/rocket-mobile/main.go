package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

func main() {
	tunSock := flag.String("tun-sock", "", "abstract unix socket name providing TUN fd from Android VpnService")
	ctrlPort := flag.Int("ctrl-port", 0, "loopback HTTP control API port")
	dnsFlag := flag.String("dns", defaultFallbackDNS, "comma-separated fallback DNS servers for Android")
	watchStdin := flag.Bool("watch-stdin", false, "exit when stdin hits EOF (parent died)")
	waitConfig := flag.Bool("wait-config", false, "wait for first POST /config before starting engine")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(mobileVersion)
		return
	}

	debug.SetMemoryLimit(256 << 20)
	debug.SetGCPercent(100)

	ring := newLogRing(logRingCapacity)
	stopTee := installLogTee(ring)
	defer stopTee()

	installAndroidFallbackDNS(*dnsFlag)

	if sock := strings.TrimSpace(*tunSock); sock != "" {
		singtun.SetFileDescriptorProvider(func() (int, error) {
			return requestTunFD(sock)
		})
		log.Printf("registered external TUN fd provider socket=@%s", strings.TrimPrefix(sock, "@"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *watchStdin {
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			log.Printf("stdin closed; shutting down %s", mobileVersion)
			stop()
		}()
	}

	ctrlToken := strings.TrimSpace(os.Getenv("ROCKET_CTRL_TOKEN"))
	store := rvstore.NewStore()
	ctl, err := newController(store, *ctrlPort, ctrlToken, ring, stop, *waitConfig)
	if err != nil {
		log.Fatalf("init controller: %v", err)
	}

	ctl.startTrafficSampler(ctx)
	ctl.startHealthWatchdog(ctx)
	ctl.startControlServer(ctx)
	ctl.run(ctx)
	ctl.shutdown()
	log.Printf("%s exited cleanly", mobileVersion)
}
