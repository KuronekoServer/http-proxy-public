// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/KuronekoServer/http-proxy-public/internal/accesslog"
	"github.com/KuronekoServer/http-proxy-public/internal/config"
	"github.com/KuronekoServer/http-proxy-public/internal/dashboard"
	"github.com/KuronekoServer/http-proxy-public/internal/proxy"
	"github.com/KuronekoServer/http-proxy-public/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "version":
		fmt.Println("kproxy", version.Version)
		return nil
	case "hash-password":
		return password()
	case "logs":
		return logs(args)
	case "serve":
	default:
		return errors.New("使い方 kproxy [serve|logs|hash-password|version]")
	}
	fs := flag.NewFlagSet("kproxy serve", flag.ContinueOnError)
	path := fs.String("config", "config.yaml", "設定ファイル")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("不明な引数 %s", fs.Arg(0))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.Log.Level)); err != nil {
		return err
	}
	slog.SetLogLoggerLevel(level)
	server, err := proxy.New(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if !cfg.Dashboard.Enabled {
		return server.Serve(ctx)
	}
	admin, err := dashboard.New(cfg.Dashboard, server.Dashboard(), server.DashboardTLS())
	if err != nil {
		return err
	}
	listener, err := admin.Listen()
	if err != nil {
		return fmt.Errorf("dashboard.listen: %w", err)
	}
	adminDone := make(chan error, 1)
	go func() {
		adminDone <- admin.Serve(ctx, listener)
		stop()
	}()
	proxyErr := server.Serve(ctx)
	stop()
	return errors.Join(proxyErr, <-adminDone)
}

func password() error {
	restore, err := hideInput(os.Stdin)
	if err != nil {
		return err
	}
	if restore != nil {
		fmt.Fprint(os.Stderr, "パスワードを入力してください > ")
	}
	line, err := bufio.NewReader(io.LimitReader(os.Stdin, 75)).ReadBytes('\n')
	if restore != nil {
		restore()
		fmt.Fprintln(os.Stderr)
	}
	defer clear(line)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	pw := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
	if len(pw) == 0 || len(pw) > 72 {
		return errors.New("パスワードは1〜72バイトで指定してください")
	}
	hash, err := bcrypt.GenerateFromPassword(pw, 12)
	if err == nil {
		fmt.Println(string(hash))
	}
	return err
}

func parseTime(v string, loc *time.Location) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.In(loc), nil
	}
	return time.ParseInLocation("2006-01-02 15:04:05", v, loc)
}

func logs(args []string) error {
	if len(args) == 0 || (args[0] != "search" && args[0] != "export" && args[0] != "verify") {
		return errors.New("使い方 kproxy logs search|export|verify -config config.yaml")
	}
	cmd := args[0]
	fs := flag.NewFlagSet("kproxy logs "+cmd, flag.ContinueOnError)
	path := fs.String("config", "config.yaml", "設定ファイル")
	var q accesslog.Query
	var from, to, format, out string
	if cmd != "verify" {
		fs.StringVar(&from, "from", "", "開始日時 (RFC3339 または YYYY-MM-DD hh:mm:ss)")
		fs.StringVar(&to, "to", "", "終了日時")
		fs.StringVar(&q.ClientIP, "client-ip", "", "送信元 IP/CIDR")
		fs.IntVar(&q.ClientPort, "client-port", 0, "送信元ポート")
		fs.StringVar(&q.DestHost, "dest", "", "接続先の部分一致")
		fs.StringVar(&q.DestIP, "dest-ip", "", "接続先 IP/CIDR")
		fs.IntVar(&q.DestPort, "dest-port", 0, "接続先ポート")
		fs.StringVar(&q.OutIP, "out-ip", "", "当サーバー発信元 IP/CIDR")
		fs.IntVar(&q.OutPort, "out-port", 0, "当サーバー発信元ポート")
		fs.StringVar(&q.ConnID, "conn-id", "", "接続 ID")
		fs.StringVar(&q.Result, "result", "", "処理結果")
		fs.IntVar(&q.Limit, "limit", 0, "最大件数 (0 は無制限)")
		def := "text"
		if cmd == "export" {
			def = "jsonl"
		}
		fs.StringVar(&format, "format", def, "csv|csv-en|text|jsonl")
		fs.StringVar(&out, "out", "", "出力先 (新規ファイル)")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("不明な引数 %s", fs.Arg(0))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if cmd == "verify" {
		v, err := accesslog.Verify(cfg.Log.Dir)
		if err != nil {
			return err
		}
		fmt.Printf("検証対象 %d ファイル、%d 件（通番 %d〜%d）\n", v.Files, v.Records, v.FirstSeq, v.LastSeq)
		for _, p := range v.Problems {
			fmt.Printf("%s 行 %d 通番 %d  %s\n", p.File, p.Line, p.Seq, p.Message)
		}
		if !v.OK {
			return fmt.Errorf("検証失敗（%d 件の問題）", len(v.Problems))
		}
		if v.Records == 0 {
			fmt.Println("検証対象の記録はありません。")
		} else {
			fmt.Println("検証成功。記録の不整合は見つかりませんでした。")
		}
		return nil
	}
	if q.From, err = parseTime(from, cfg.Location()); err != nil {
		return err
	}
	if q.To, err = parseTime(to, cfg.Location()); err != nil {
		return err
	}
	if out == "" || out == "-" {
		return accesslog.Export(cfg.Log.Dir, q, os.Stdout, format)
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(accesslog.Export(cfg.Log.Dir, q, f, format), f.Close())
}
