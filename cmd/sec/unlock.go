package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"

	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/store"
)

func cmdInit(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "from", value: true}, flag{long: "import", value: true}, flag{long: "stdin"})
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return errors.New("usage: sec init [--from HOST] [--import FILE] [--stdin]")
	}
	if store.Exists(d.Store) {
		return fmt.Errorf("there is already a store at %s (sec status shows it)", d.Store)
	}
	if from := p.str("from"); from != nil {
		say("Copying the store from %s…", *from)
		if err := syncTarget(d, *from, syncOpts{init: true, clone: true}); err != nil {
			return err
		}
		say("")
		say("Unlock it with the store's passphrase (or another unlock method):")
		return unlock(d, unlockOpts{stdin: p.has("stdin")})
	}
	say("Creating a store at %s", d.Store)
	say(dim("The passphrase unlocks sec after a restart and on new machines. It cannot be recovered."))
	pass, err := newPassphrase(p.has("stdin"))
	if err != nil {
		return err
	}
	identity, recipient, err := store.GenerateIdentity()
	if err != nil {
		return err
	}
	scrypt, err := age.NewScryptRecipient(pass)
	if err != nil {
		return err
	}
	wrapped, err := store.WrapIdentity(identity, scrypt)
	if err != nil {
		return err
	}
	st, err := store.Create(d.Store, recipient)
	if err != nil {
		return err
	}
	if err := st.AddUnlock("passphrase", wrapped); err != nil {
		return err
	}
	if _, err := client.Do(d, &proto.Request{Op: proto.OpUnlock, Identity: identity}); err != nil {
		return err
	}
	say("%s store created and unlocked", green("✓"))
	file := ""
	if f := p.str("import"); f != nil {
		file = *f
	} else if home, err := os.UserHomeDir(); err == nil {
		legacyFile := filepath.Join(home, ".secrets", ".env")
		if _, err := os.Stat(legacyFile); err == nil && interactive() && confirm(fmt.Sprintf("Import the secrets in %s?", legacyFile), true) {
			file = legacyFile
		}
	}
	if file != "" {
		if err := importFile(d, file, false, false); err != nil {
			return err
		}
	}
	say("")
	say("Next:")
	say("  sec ls                      what is stored")
	say("  sec sync HOST               share the store with another machine (it needs sec too)")
	say("  sec service install         keep the daemon running across logins")
	return nil
}

func newPassphrase(fromStdin bool) (string, error) {
	if fromStdin || !interactive() {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", errors.New("no passphrase on stdin")
		}
		pass := strings.TrimRight(line, "\r\n")
		if pass == "" {
			return "", errors.New("empty passphrase")
		}
		return pass, nil
	}
	for {
		pass, err := readSecret("Passphrase: ")
		if err != nil {
			return "", err
		}
		if len(pass) < 12 {
			say(yellow("Use at least 12 characters; the store may be copied to other machines and backups, where it can be attacked offline."))
			continue
		}
		again, err := readSecret("Again: ")
		if err != nil {
			return "", err
		}
		if again != pass {
			say(yellow("They differ. Try again."))
			continue
		}
		return pass, nil
	}
}

type unlockOpts struct {
	stdin bool
	ttl   string
}

func cmdUnlock(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "stdin"}, flag{long: "ttl", value: true}, flag{long: "remote", value: true},
		flag{long: "identity-stdin"}, flag{long: "remote-sec", value: true})
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return errors.New("usage: sec unlock [--ttl DURATION] [--stdin] [--remote HOST]")
	}
	o := unlockOpts{stdin: p.has("stdin")}
	if t := p.str("ttl"); t != nil {
		o.ttl = *t
	}
	if p.has("identity-stdin") {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
		if err != nil {
			return err
		}
		if _, err := client.Do(d, &proto.Request{Op: proto.OpUnlock, Identity: strings.TrimSpace(string(b)), TTL: o.ttl}); err != nil {
			return err
		}
		say("%s sec unlocked on %s", green("✓"), hostname())
		return nil
	}
	if host := p.str("remote"); host != nil {
		return unlockRemote(d, *host, o, strOr(p.str("remote-sec"), os.Getenv("SEC_REMOTE_SEC")))
	}
	return unlock(d, o)
}

func unlock(d paths.Dirs, o unlockOpts) error {
	st, err := store.Open(d.Store)
	if err != nil {
		return err
	}
	if resp, err := client.Do(d, &proto.Request{Op: proto.OpStatus}); err == nil && !resp.Status.Locked && o.ttl == "" {
		say("sec is already unlocked")
		return nil
	}
	identity, method, err := obtainIdentity(d, st, o.stdin)
	if err != nil {
		return err
	}
	if _, err := client.Do(d, &proto.Request{Op: proto.OpUnlock, Identity: identity, TTL: o.ttl}); err != nil {
		return err
	}
	until := ""
	if o.ttl != "" {
		until = " for " + o.ttl
	}
	say("%s unlocked%s %s", green("✓"), until, dim("(with "+method+")"))
	return nil
}

func unlockRemote(d paths.Dirs, host string, o unlockOpts, remoteSec string) error {
	st, err := store.Open(d.Store)
	if err != nil {
		return err
	}
	identity, method, err := obtainIdentity(d, st, o.stdin)
	if err != nil {
		return err
	}
	args := []string{"unlock", "--identity-stdin"}
	if o.ttl != "" {
		args = append(args, "--ttl", o.ttl)
	}
	cmd := exec.Command("ssh", host, remoteCommand(remoteSec, args...))
	cmd.Stdin = strings.NewReader(identity + "\n")
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("unlocking %s: %w", host, err)
	}
	say(dim("(unlocked with " + method + " here)"))
	return nil
}

// obtainIdentity recovers the store identity: first with this machine's
// identity file (plain keys or hardware plugins, which may ask for a touch),
// then with a passphrase. It returns the identity and a description of the
// unlock method that worked.
//
// An unlock file only counts if what it holds is this store's key, and a
// revocation marker only counts if that key made it: both arrive by sync from
// places that may not be trustworthy.
func obtainIdentity(d paths.Dirs, st *store.Store, passFromStdin bool) (string, string, error) {
	methods, err := st.UnlockMethods()
	if err != nil {
		return "", "", err
	}
	var keyed, scrypt []store.UnlockMethod
	for _, m := range methods {
		switch {
		case m.Path == "":
		case contains(m.Types, "scrypt"):
			scrypt = append(scrypt, m)
		default:
			keyed = append(keyed, m)
		}
	}
	// Unmarked methods first.
	sort.SliceStable(keyed, func(i, j int) bool { return !keyed[i].Revoked && keyed[j].Revoked })
	sort.SliceStable(scrypt, func(i, j int) bool { return !scrypt[i].Revoked && scrypt[j].Revoked })
	check := func(m store.UnlockMethod, identity string) bool {
		k, err := store.NewKeys(st.Meta, identity)
		if err != nil {
			return false
		}
		if m.Revoked {
			if k.VerifyRevocation(m.Label, m.Marker) {
				return false
			}
			warn(fmt.Sprintf("ignoring a removal marker for %s that was not made with the store key", m.Label))
		}
		return true
	}
	ids, err := loadIdentityFile(d)
	if err != nil {
		return "", "", err
	}
	if len(ids) > 0 {
		for _, m := range keyed {
			data, err := os.ReadFile(m.Path)
			if err != nil {
				continue
			}
			if identity, err := store.UnwrapIdentity(data, ids...); err == nil && check(m, identity) {
				return identity, m.Label, nil
			}
		}
	}
	if len(scrypt) == 0 {
		return "", "", fmt.Errorf("no unlock method works on this machine. Add one from a machine that can unlock (sec recipients add …), or put a matching key in %s", d.IdentityFile())
	}
	try := func(pass string) (string, string, bool) {
		pid, err := age.NewScryptIdentity(pass)
		if err != nil {
			return "", "", false
		}
		// sec writes work factor 18; refuse files that would take minutes and
		// gigabytes to open.
		pid.SetMaxWorkFactor(20)
		for _, m := range scrypt {
			data, err := os.ReadFile(m.Path)
			if err != nil {
				continue
			}
			if identity, err := store.UnwrapIdentity(data, pid); err == nil && check(m, identity) {
				return identity, m.Label, true
			}
		}
		return "", "", false
	}
	if passFromStdin || !interactive() {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", "", errors.New("no terminal to ask for the passphrase; pass it on stdin with --stdin")
		}
		if id, label, ok := try(strings.TrimRight(line, "\r\n")); ok {
			return id, label, nil
		}
		return "", "", errors.New("wrong passphrase")
	}
	for attempt := 0; attempt < 3; attempt++ {
		pass, err := readSecret("Passphrase: ")
		if err != nil {
			return "", "", err
		}
		if id, label, ok := try(pass); ok {
			return id, label, nil
		}
		say(yellow("Wrong passphrase."))
	}
	return "", "", errors.New("wrong passphrase")
}

// loadIdentityFile reads this machine's age identities. Plugin identities (for
// example AGE-PLUGIN-SE-… for the Secure Enclave, AGE-PLUGIN-YUBIKEY-…) run the
// plugin, which may ask for Touch ID, a PIN or a touch.
func loadIdentityFile(d paths.Dirs) ([]age.Identity, error) {
	data, err := os.ReadFile(d.IdentityFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ui := plugin.NewTerminalUI(func(format string, v ...any) { say(format, v...) }, func(format string, v ...any) { warn(fmt.Sprintf(format, v...)) })
	var ids []age.Identity
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "AGE-PLUGIN-") {
			id, err := plugin.NewIdentity(line, ui)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", d.IdentityFile(), err)
			}
			ids = append(ids, id)
			continue
		}
		parsed, err := age.ParseIdentities(strings.NewReader(line))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d.IdentityFile(), err)
		}
		ids = append(ids, parsed...)
	}
	return ids, nil
}

func cmdLock(d paths.Dirs, args []string) error {
	if len(args) > 0 {
		return errors.New("usage: sec lock")
	}
	if !client.Running(d) {
		say("sec is locked (the daemon is not running)")
		return nil
	}
	if _, err := client.Call(d, &proto.Request{Op: proto.OpLock}); err != nil {
		return err
	}
	say("%s locked", green("✓"))
	return nil
}

func cmdStatus(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "json"})
	if err != nil {
		return err
	}
	if !store.Exists(d.Store) {
		say("No store at %s. Create one with `sec init`, or copy one with `sec init --from HOST`.", d.Store)
		return nil
	}
	st, err := store.Open(d.Store)
	if err != nil {
		return err
	}
	var s *proto.Status
	if client.Running(d) {
		resp, err := client.Do(d, &proto.Request{Op: proto.OpStatus})
		if err != nil {
			return err
		}
		s = resp.Status
	}
	if p.has("json") {
		return printJSON(s)
	}
	row := func(k, v string) { fmt.Printf("%-10s %s\n", k, v) }
	row("store", fmt.Sprintf("%s  %s", d.Store, dim("id "+shortID(st.Meta.ID))))
	switch {
	case s == nil:
		row("state", "locked "+dim("(daemon not running; any sec command starts it)"))
	case s.Locked:
		row("state", yellow("locked")+dim("  unlock with `sec unlock`"))
	default:
		until := ""
		if s.ExpiresAt != "" {
			until = ", until " + localTime(s.ExpiresAt)
		}
		row("state", green("unlocked")+dim(" since "+localTime(s.UnlockedAt)+until))
	}
	if s != nil {
		row("secrets", fmt.Sprint(s.Secrets))
		hard := yellow("not hardened")
		if s.Hardened {
			hard = "hardened against same-user debugging"
		}
		row("daemon", fmt.Sprintf("pid %d, sec %s, %s", s.PID, s.Version, hard))
		if s.Version != secVersion() {
			row("", yellow(fmt.Sprintf("this command is sec %s; restart the daemon to use it (sec daemon --stop; sec unlock)", secVersion())))
		}
		row("audit", s.Audit)
	}
	methods, _ := st.UnlockMethods()
	var ms []string
	for _, m := range methods {
		if m.Path != "" {
			ms = append(ms, m.Label+dim(" ("+strings.Join(m.Types, ",")+")"))
		}
	}
	row("unlock", strings.Join(ms, ", "))
	if rs := loadRemotes(d); len(rs.Remotes) > 0 {
		var parts []string
		for _, name := range rs.names() {
			parts = append(parts, name+dim(" ("+ago(rs.Remotes[name].LastSync)+")"))
		}
		row("synced", strings.Join(parts, ", "))
	}
	if s != nil {
		for _, c := range s.Conflicts {
			row("conflict", yellow(c)+dim("  sec resolve "+c))
		}
		for _, pr := range s.Problems {
			row("problem", red(pr))
		}
	}
	return nil
}

const recipientsUsage = `sec recipients lists and changes the ways the store can be unlocked. The
store key is encrypted once per method (files in the store's unlock/ folder).

  sec recipients                          list them
  sec recipients add passphrase LABEL     another passphrase
  sec recipients add keyfile [LABEL]      a key in this machine's identity file, so the
                                          daemon unlocks on its own when it starts. Anyone
                                          who can read that file can unlock the store
  sec recipients add LABEL RECIPIENT      an age recipient: age1… or a plugin recipient
                                          such as age1se1… (Secure Enclave, Touch ID) or
                                          age1yubikey1…; put the matching identity in
                                          the identity file (sec path --config)
  sec recipients rm LABEL                 remove one, on every machine after sync

Adding asks you to unlock first, with a method that already works.`

func cmdRecipients(d paths.Dirs, args []string) error {
	st, err := store.Open(d.Store)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		methods, err := st.UnlockMethods()
		if err != nil {
			return err
		}
		for _, m := range methods {
			if m.Path == "" {
				continue
			}
			mark := ""
			if m.Revoked {
				mark = "  (marked for removal; takes effect at the next unlock)"
			}
			fmt.Printf("%-20s %s%s\n", m.Label, strings.Join(m.Types, ", "), mark)
		}
		return nil
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Println(recipientsUsage)
		return nil
	case "rm":
		if len(args) != 2 {
			return errors.New("usage: sec recipients rm LABEL")
		}
		say("Unlock first to prove you may remove a way in:")
		identity, _, err := obtainIdentity(d, st, false)
		if err != nil {
			return err
		}
		k, err := store.NewKeys(st.Meta, identity)
		if err != nil {
			return err
		}
		methods, err := st.UnlockMethods()
		if err != nil {
			return err
		}
		live, found := 0, false
		for _, m := range methods {
			if m.Path != "" && !(m.Revoked && k.VerifyRevocation(m.Label, m.Marker)) {
				live++
				found = found || m.Label == args[1]
			}
		}
		if !found {
			return fmt.Errorf("no unlock method named %s", args[1])
		}
		if live == 1 {
			return errors.New("that is the only way to unlock the store; add another first")
		}
		if err := st.RevokeUnlock(k, args[1]); err != nil {
			return err
		}
		say("%s removed %s. Run `sec sync` to remove it on the other machines too.", green("✓"), args[1])
		say(dim("A copy made before removal still opens the store with the old secret."))
		return nil
	case "add":
	default:
		return errors.New("usage: sec recipients [add …|rm LABEL]; see sec recipients --help")
	}
	if len(args) < 2 {
		return errors.New("usage: sec recipients [add …|rm LABEL]; see sec recipients --help")
	}
	var label string
	var rcp age.Recipient
	var keyfileLine string
	switch args[1] {
	case "passphrase":
		if len(args) != 3 {
			return errors.New("usage: sec recipients add passphrase LABEL")
		}
		label = args[2]
	case "keyfile":
		label = "keyfile-" + strings.ToLower(hostname())
		if len(args) == 3 {
			label = args[2]
		}
	default:
		if len(args) != 3 {
			return errors.New("usage: sec recipients add LABEL RECIPIENT")
		}
		label = args[1]
		if rcp, err = parseAnyRecipient(args[2]); err != nil {
			return err
		}
	}
	if !store.ValidLabel(label) {
		return fmt.Errorf("%q is not a valid label: use lowercase letters, digits, '.', '_' and '-'", label)
	}
	say("Unlock first to prove you may add a way in:")
	identity, _, err := obtainIdentity(d, st, false)
	if err != nil {
		return err
	}
	switch args[1] {
	case "passphrase":
		say("The new passphrase:")
		pass, err := newPassphrase(false)
		if err != nil {
			return err
		}
		if rcp, err = age.NewScryptRecipient(pass); err != nil {
			return err
		}
	case "keyfile":
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			return err
		}
		rcp = id.Recipient()
		keyfileLine = fmt.Sprintf("# sec unlock method %s, created %s\n%s\n", label, time.Now().Format("2006-01-02"), id.String())
	}
	wrapped, err := store.WrapIdentity(identity, rcp)
	if err != nil {
		return err
	}
	if keyfileLine != "" {
		if err := os.MkdirAll(d.Config, 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(d.IdentityFile(), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.WriteString(keyfileLine); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if err := st.AddUnlock(label, wrapped); err != nil {
		return err
	}
	say("%s added %s. Run `sec sync` to send it to the other machines.", green("✓"), label)
	if keyfileLine != "" {
		say(dim("The daemon now unlocks itself at start with " + d.IdentityFile() + "."))
		say(dim("That file is as sensitive as the passphrase: anyone who can read it can unlock the store."))
	}
	return nil
}

func parseAnyRecipient(s string) (age.Recipient, error) {
	if rs, err := age.ParseRecipients(strings.NewReader(s)); err == nil && len(rs) == 1 {
		return rs[0], nil
	}
	ui := plugin.NewTerminalUI(func(format string, v ...any) { say(format, v...) }, func(format string, v ...any) { warn(fmt.Sprintf(format, v...)) })
	r, err := plugin.NewRecipient(s, ui)
	if err != nil {
		return nil, fmt.Errorf("%q is not an age recipient: %w", s, err)
	}
	return r, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func strOr(p *string, def string) string {
	if p != nil {
		return *p
	}
	return def
}

func hostname() string {
	h, _ := os.Hostname()
	h, _, _ = strings.Cut(h, ".")
	return h
}
