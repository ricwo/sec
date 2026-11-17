package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/daemon"
	"github.com/ricwo/sec/internal/paths"
)

func cmdDaemon(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "stop"})
	if err != nil {
		return err
	}
	if p.has("stop") {
		if !client.Running(d) {
			say("the daemon is not running")
			return nil
		}
		if err := client.Stop(d); err != nil {
			return err
		}
		say("%s daemon stopped; sec is locked until the next unlock", green("✓"))
		return nil
	}
	logger := log.New(os.Stderr, "sec daemon: ", log.LstdFlags)
	err = daemon.Run(d, secVersion(), logger)
	if errors.Is(err, daemon.ErrRunning) {
		logger.Print(err)
		return nil
	}
	return err
}

const systemdUnit = `[Unit]
Description=sec secrets daemon
Documentation=https://github.com/ricwo/sec

[Service]
ExecStart=%s daemon
Restart=on-failure
LimitCORE=0

[Install]
WantedBy=default.target
`

const launchdPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>%s</string>
	<key>ProgramArguments</key><array><string>%s</string><string>daemon</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
	<key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`

func cmdService(d paths.Dirs, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sec service install|uninstall|status")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	// Prefer the path on PATH (say ~/.local/bin/sec, often a symlink), so the
	// service keeps working when the binary behind it is replaced.
	if p, err := exec.LookPath("sec"); err == nil {
		if r, err := filepath.EvalSymlinks(p); err == nil && r == exe {
			if abs, err := filepath.Abs(p); err == nil {
				exe = abs
			}
		}
	}
	run := func(name string, args ...string) error {
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	switch runtime.GOOS {
	case "linux":
		unit := filepath.Join(home, ".config/systemd/user/sec.service")
		switch args[0] {
		case "install":
			if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(unit, []byte(fmt.Sprintf(systemdUnit, exe)), 0o644); err != nil {
				return err
			}
			client.Stop(d) // hand the socket over to the service
			if err := run("systemctl", "--user", "daemon-reload"); err != nil {
				return err
			}
			if err := run("systemctl", "--user", "enable", "--now", "sec.service"); err != nil {
				return err
			}
			say("%s installed %s and started it", green("✓"), unit)
			say(dim("It starts locked; unlock with `sec unlock`. On a server, `loginctl enable-linger` keeps it running without a login."))
		case "uninstall":
			run("systemctl", "--user", "disable", "--now", "sec.service")
			if err := os.Remove(unit); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			run("systemctl", "--user", "daemon-reload")
			say("%s removed the sec service", green("✓"))
		case "status":
			out, _ := exec.Command("systemctl", "--user", "status", "sec.service", "--no-pager").CombinedOutput()
			fmt.Print(string(out))
		default:
			return errors.New("usage: sec service install|uninstall|status")
		}
	case "darwin":
		plist := filepath.Join(home, "Library/LaunchAgents", client.LaunchdLabel+".plist")
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		switch args[0] {
		case "install":
			if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
				return err
			}
			if err := os.MkdirAll(d.State, 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(plist, []byte(fmt.Sprintf(launchdPlist, client.LaunchdLabel, exe, d.DaemonLog())), 0o644); err != nil {
				return err
			}
			client.Stop(d)
			run("launchctl", "bootout", domain+"/"+client.LaunchdLabel)
			if err := run("launchctl", "bootstrap", domain, plist); err != nil {
				return err
			}
			say("%s installed %s and started it", green("✓"), plist)
			say(dim("It starts locked; unlock with `sec unlock`."))
		case "uninstall":
			run("launchctl", "bootout", domain+"/"+client.LaunchdLabel)
			if err := os.Remove(plist); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			say("%s removed the sec launch agent", green("✓"))
		case "status":
			out, _ := exec.Command("launchctl", "print", domain+"/"+client.LaunchdLabel).CombinedOutput()
			fmt.Print(string(out))
		default:
			return errors.New("usage: sec service install|uninstall|status")
		}
	default:
		return fmt.Errorf("sec service is not supported on %s; run `sec daemon` under your service manager", runtime.GOOS)
	}
	return nil
}
