//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	sblog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

type stderrLogWriter struct{}

func (w *stderrLogWriter) WriteMessage(level sblog.Level, message string) {
	if level <= sblog.LevelWarn {
		_, _ = fmt.Fprintf(os.Stderr, "[sing-box:%d] %s\n", level, message)
	}
}

func parseBoxOptions(ctx context.Context, cfgJSON []byte) (option.Options, context.Context, error) {
	boxCtx := include.Context(ctx)
	var options option.Options
	if err := singjson.UnmarshalContext(boxCtx, cfgJSON, &options); err != nil {
		return options, boxCtx, fmt.Errorf("parse sing-box options: %w", err)
	}
	return options, boxCtx, nil
}

func main() {
	mode := "run"
	if len(os.Args) > 1 {
		mode = strings.ToLower(strings.TrimSpace(os.Args[1]))
	}
	cfgBytes, err := io.ReadAll(io.LimitReader(os.Stdin, 512*1024))
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "read stdin failed: %v\n", err)
		os.Exit(1)
	}
	if len(strings.TrimSpace(string(cfgBytes))) == 0 {
		_, _ = fmt.Fprintln(os.Stderr, "empty sing-box config on stdin")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	options, boxCtx, err := parseBoxOptions(ctx, cfgBytes)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	instance, err := box.New(box.Options{
		Context:           boxCtx,
		Options:           options,
		PlatformLogWriter: &stderrLogWriter{},
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "sing-box init failed: %v\n", err)
		os.Exit(1)
	}

	switch mode {
	case "test", "-test", "--test", "check":
		_ = instance.Close()
		fmt.Println("Configuration OK.")
		return
	case "run":
		if err := instance.Start(); err != nil {
			_ = instance.Close()
			_, _ = fmt.Fprintf(os.Stderr, "sing-box start failed: %v\n", err)
			os.Exit(1)
		}
		<-ctx.Done()
		_ = instance.Close()
	default:
		_ = instance.Close()
		_, _ = fmt.Fprintln(os.Stderr, errors.New("usage: snc-singbox.exe [test|run] < config.json"))
		os.Exit(2)
	}
}
