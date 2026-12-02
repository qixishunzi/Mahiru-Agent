// Command mahiru-agent runs on every managed server.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agent"
	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/qixishunzi/Mahiru-Agent/version"
)

func main() {
	agent.Version = version.Version
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = run(os.Args[2:])
	case "register":
		err = register(os.Args[2:])
	case "info":
		err = info(os.Args[2:])
	case "proxy-test":
		err = proxyTest()
	case "version", "--version":
		fmt.Printf("mahiru-agent %s (commit %s, built %s)\n", version.Version, version.Commit, version.BuildDate)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `Mahiru agent %s

Usage:
  mahiru-agent register --panel URL --token TOKEN [--config /etc/mahiru/agent.json] [--data-dir DIR] [--mode ws|poll]
  mahiru-agent run [--config /etc/mahiru/agent.json]
  mahiru-agent info [--config /etc/mahiru/agent.json]   (key=value lines for scripts)
  mahiru-agent proxy-test < params.json   (one node test, used by the panel; result on the last line)
  mahiru-agent version
`, version.Version)
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mahiru/agent.json", "config file")
	fs.Parse(args)
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	logs := agent.NewLogBuffer()
	var lvl slog.Level
	if lvl.UnmarshalText([]byte(cfg.LogLevel)) != nil {
		lvl = slog.LevelInfo
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: lvl})))
	slog.Info("starting mahiru agent", "version", version.Version, "server_id", cfg.ServerID)
	a, err := agent.New(cfg, logs)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return a.Run(ctx)
}

func register(args []string) error {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	panel := fs.String("panel", "", "panel URL")
	token := fs.String("token", "", "one-time registration token")
	cfgPath := fs.String("config", "/etc/mahiru/agent.json", "config file to write")
	dataDir := fs.String("data-dir", "/var/lib/mahiru-agent", "data directory")
	mode := fs.String("mode", "ws", "ws or poll")
	pin := fs.String("panel-pin", "", "pin the panel's TLS public key (sha256//<base64>, for self-signed panels)")
	fs.Parse(args)
	if *panel == "" || *token == "" {
		return fmt.Errorf("--panel and --token are required")
	}
	base := strings.TrimSuffix(*panel, "/")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tc, err := agent.TLSConfig(&agent.Config{PanelPin: *pin})
	if err != nil {
		return err
	}
	httpc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil}}
	resp, err := agent.Register(ctx, base, *token, version.Version, agent.HostInfo(), httpc)
	if err != nil {
		return err
	}
	cfg := &agent.Config{PanelURL: base, ServerID: resp.ServerID, Credential: resp.Credential, WSURL: resp.WSURL,
		PollURL: resp.PollURL, Mode: *mode, DataDir: *dataDir, PanelPin: *pin}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return err
	}
	if err := cfg.Save(*cfgPath); err != nil {
		return err
	}
	fmt.Println("registered as server", resp.ServerID)
	return nil
}

// proxyTest runs one node test (the parameters of the outbound.test task, as
// JSON on stdin) and prints the result after agentproto.ProxyTestResultPrefix on the last line.
// The panel uses it to test from its own network with the bundled agent.
func proxyTest() error {
	var p map[string]any
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 4<<20)).Decode(&p); err != nil {
		return fmt.Errorf("parameters: %w", err)
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res, err := agent.ProxyTest(ctx, p, func(int, string) {})
	if err != nil {
		return err
	}
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	fmt.Printf("\n%s%s\n", agentproto.ProxyTestResultPrefix, b)
	return nil
}

// info prints the registration as key=value lines (no credential), for the
// management script.
func info(args []string) error {
	fs := flag.NewFlagSet("info", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mahiru/agent.json", "config file")
	fs.Parse(args)
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	fmt.Printf("version=%s\nserver_id=%s\npanel_url=%s\npanel_pin=%s\nmode=%s\ndata_dir=%s\n",
		version.Version, cfg.ServerID, cfg.PanelURL, cfg.PanelPin, cfg.Mode, cfg.DataDir)
	return nil
}
