package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"filippo.io/age"

	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/store"
)

// cmdRekey moves the store to a new store key. Removing an unlock method only
// retires a way in; anyone who held the old key (or an old unlock file and its
// passphrase) can still read everything, including secrets added later. A new
// key ends that for everything written from now on.
func cmdRekey(d paths.Dirs, args []string) error {
	hardenSelf()
	p, err := parseArgs(args, flag{long: "stdin"})
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return errors.New("usage: sec rekey [--stdin]")
	}
	st, err := openStore(d)
	if err != nil {
		return err
	}
	say("Unlock with the current key first:")
	u, err := obtainIdentity(d, st, p.has("stdin"))
	if err != nil {
		return err
	}
	old, err := store.NewKeys(st.Meta, u.identity)
	if err != nil {
		return err
	}
	byName, _, err := st.Scan(nil)
	if err != nil {
		return err
	}
	var versions []*store.Version
	skipped := 0
	for _, vs := range byName {
		for _, v := range vs {
			if err := old.Decrypt(v); err != nil {
				skipped++
				continue
			}
			versions = append(versions, v)
		}
	}
	say("The new store key gets a new passphrase (other unlock methods are not carried over):")
	pass, err := newPassphrase(p.has("stdin"))
	if err != nil {
		return err
	}
	identity, recipient, err := store.GenerateIdentity()
	if err != nil {
		return err
	}
	parent, base := filepath.Dir(d.Store), filepath.Base(d.Store)
	stamp := time.Now().Format("20060102-150405")
	tmp := filepath.Join(parent, "."+base+".rekey-"+stamp)
	ns, err := store.CreateWithID(tmp, recipient, store.NewID())
	if err != nil {
		return err
	}
	nk, err := store.NewKeys(ns.Meta, identity)
	if err != nil {
		return err
	}
	for _, v := range versions {
		if err := ns.Reseal(nk, v); err != nil {
			os.RemoveAll(tmp)
			return fmt.Errorf("re-encrypting %s: %w", v.Name, err)
		}
	}
	scrypt, err := age.NewScryptRecipient(pass)
	if err != nil {
		return err
	}
	wrapped, err := store.WrapIdentity(identity, scrypt)
	if err != nil {
		return err
	}
	if err := ns.AddUnlock("passphrase", wrapped); err != nil {
		return err
	}
	// Swap: the old store is kept beside the new one until its owner deletes it.
	oldDir := filepath.Join(parent, "."+base+".before-rekey-"+stamp)
	if err := os.Rename(d.Store, oldDir); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	if err := os.Rename(tmp, d.Store); err != nil {
		os.Rename(oldDir, d.Store)
		return err
	}
	if err := store.WritePin(d.TrustFile(), d.Store, ns.Meta); err != nil {
		return err
	}
	if _, err := client.Do(d, &proto.Request{Op: proto.OpUnlock, Identity: identity, Method: "passphrase", Redact: []string{pass}}); err != nil {
		return err
	}
	say("%s rekeyed %s: new store id %s, unlocked", green("✓"), plural(len(versions), "version", "versions"), shortID(ns.Meta.ID))
	if skipped > 0 {
		say(yellow(fmt.Sprintf("  %s could not be read with the old key and were left out", plural(skipped, "file", "files"))))
	}
	say("")
	say("Next:")
	say("  delete the old store once you are happy: rm -r %s", oldDir)
	say("  on each other machine: sec init --from %s --replace   (or, where Syncthing brings the", hostname())
	say("    new store, sec init --trust); copies elsewhere still open with the old key, so delete them")
	say("  add other unlock methods again: sec recipients add …")
	return nil
}
