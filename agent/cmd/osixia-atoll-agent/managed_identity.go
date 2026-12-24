package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/osixia/atoll/agent/internal/accounts"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/agentipc"
)

const isletUIDBase = 0x41540000

// isletIdentityDir is where the accounts of the islets and of the persons
// are published; a variable for the tests.
var isletIdentityDir = "/run/userdb"

func runtimeIsletUID(uid int) bool {
	return uid >= isletUIDBase && uid < isletUIDBase+envlist.HostIndex
}

func isletIdentityName(uid int) string {
	return "osixia-atoll-qemu-" + strconv.Itoa(uid-isletUIDBase)
}

// Existing development domains keep their original numeric ownership until
// removed. New domains use the same numeric UID and GID.
func managedIsletGroup(uid int) (uint32, error) {
	if runtimeIsletUID(uid) {
		return uint32(uid), nil
	}
	account, err := accounts.LookupId(strconv.Itoa(uid))
	if err != nil || uid <= 0 {
		return 0, errors.New("unknown islet identity")
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 31)
	if err != nil || gid == 0 {
		return 0, errors.New("invalid islet group")
	}
	return uint32(gid), nil
}

func openIsletIdentityDir() (*os.Root, error) {
	info, err := os.Lstat(isletIdentityDir)
	if err != nil {
		return nil, err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("unsafe runtime identity directory")
	}
	return os.OpenRoot(isletIdentityDir)
}

func identityRecord(root *os.Root, name, contents string) error {
	temporary := ".osixia-atoll-" + rand.Text()
	f, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(temporary)
	_, err = f.WriteString(contents)
	if err == nil {
		err = f.Chmod(0644)
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := root.Link(temporary, name); !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0644 || info.Size() != int64(len(contents)) {
		return errors.New("unexpected runtime identity record")
	}
	data, err := root.ReadFile(name)
	if err != nil || string(data) != contents {
		return errors.New("unexpected runtime identity content")
	}
	return nil
}

func identityAlias(root *os.Root, target, alias string) error {
	err := root.Symlink(target, alias)
	if errors.Is(err, os.ErrExist) {
		actual, readErr := root.Readlink(alias)
		if readErr == nil && actual == target {
			return nil
		}
		return errors.New("conflicting runtime identity alias")
	}
	return err
}

// NSS is used by libvirt, while the statically built agent uses numeric IDs.
// A site account that already uses either number or name blocks publication.
func checkIdentityNSS(ctx context.Context, database, key, name, number string, required bool) error {
	return checkAccountNSS(ctx, database, key, name, number, "/nonexistent", required)
}

// checkAccountNSS is checkIdentityNSS for an account whose home is home.
func checkAccountNSS(ctx context.Context, database, key, name, number, home string, required bool) error {
	out, err := exec.CommandContext(ctx, "/usr/bin/getent", database, key).Output()
	var exit *exec.ExitError
	if !required && errors.As(err, &exit) && exit.ExitCode() == 2 {
		return nil
	}
	fields := strings.Split(strings.TrimSpace(string(out)), ":")
	if err != nil || len(fields) < 4 || fields[0] != name || fields[2] != number ||
		database == "passwd" && (len(fields) != 7 || fields[3] != number || fields[5] != home || fields[6] != "/usr/sbin/nologin") {
		return fmt.Errorf("conflicting or unavailable runtime identity in %s", database)
	}
	return nil
}

func prepareIsletIdentity(ctx context.Context, uid int, render bool) error {
	if !runtimeIsletUID(uid) {
		return errors.New("invalid runtime islet UID")
	}
	name := isletIdentityName(uid)
	return prepareRuntimeIdentity(ctx, name, uid, func(root *os.Root) ([]string, error) {
		return publishIsletGroups(root, name, render)
	})
}

// prepareSystemVMIdentity publishes the account of a system VM, as those of
// the islets, before each start: KVM and the way to its own directory of
// libvirt are its only groups, never those of the islets.
func prepareSystemVMIdentity(ctx context.Context, a sysvm.Account) error {
	if !slices.Contains(sysvm.Accounts(), a) {
		return errors.New("unknown system VM account")
	}
	return prepareRuntimeIdentity(ctx, a.Name, a.UID, func(root *os.Root) ([]string, error) {
		groups := []string{"kvm", agentipc.SystemVMsGroup}
		return groups, publishMemberships(root, a.Name, groups)
	})
}

// prepareRuntimeIdentity publishes the account name of number uid, its group
// of the same number and the groups publish gives it, then checks what the
// system says of it.
func prepareRuntimeIdentity(ctx context.Context, name string, uid int, publish func(*os.Root) ([]string, error)) error {
	root, err := openIsletIdentityDir()
	if err != nil {
		return err
	}
	defer root.Close()
	number := strconv.Itoa(uid)
	for _, database := range []string{"passwd", "group"} {
		for _, key := range []string{name, number} {
			if err := checkIdentityNSS(ctx, database, key, name, number, false); err != nil {
				return err
			}
		}
	}
	group := fmt.Sprintf("{\"groupName\":%q,\"gid\":%d,\"disposition\":\"system\"}\n", name, uid)
	account := fmt.Sprintf("{\"userName\":%q,\"uid\":%d,\"gid\":%d,\"disposition\":\"system\",\"locked\":true,\"shell\":\"/usr/sbin/nologin\",\"homeDirectory\":\"/nonexistent\"}\n", name, uid, uid)
	for _, record := range []struct{ suffix, data string }{{".group", group}, {".user", account}} {
		if err := identityRecord(root, name+record.suffix, record.data); err != nil {
			return err
		}
		if err := identityAlias(root, name+record.suffix, number+record.suffix); err != nil {
			return err
		}
	}
	groups, err := publish(root)
	if err != nil {
		return err
	}
	if err := checkIdentityNSS(ctx, "passwd", number, name, number, true); err != nil {
		return err
	}
	if err := checkIdentityNSS(ctx, "group", number, name, number, true); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, "/usr/bin/id", "-G", name).Output()
	if err != nil {
		return err
	}
	actual := strings.Fields(string(out))
	expected := []string{number}
	for _, groupName := range groups {
		group, err := user.LookupGroup(groupName)
		if err != nil || !slices.Contains(actual, group.Gid) {
			return fmt.Errorf("runtime identity does not have group %s", groupName)
		}
		expected = append(expected, group.Gid)
	}
	for _, group := range actual {
		if !slices.Contains(expected, group) {
			return errors.New("unexpected supplementary group for a runtime identity")
		}
	}
	return nil
}

// Remove the previous grant before checking the actual groups through NSS.
// A failure to revoke prevents the next start.
func publishIsletGroups(root *os.Root, name string, render bool) ([]string, error) {
	groups := []string{"kvm", agentipc.IsletsGroup}
	if render {
		groups = append(groups, "render")
	} else if err := root.Remove(name + ":render.membership"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return groups, publishMemberships(root, name, groups)
}

// publishMemberships puts the account name in groups and in its own.
func publishMemberships(root *os.Root, name string, groups []string) error {
	for _, groupName := range append(slices.Clone(groups), name) {
		if err := identityRecord(root, name+":"+groupName+".membership", "{}\n"); err != nil {
			return err
		}
	}
	return nil
}

func renderNodePresent() bool {
	_, err := os.Stat(managedRenderNode)
	return err == nil
}

func removeIsletIdentity(uid int) error {
	if !runtimeIsletUID(uid) {
		return nil
	}
	root, err := openIsletIdentityDir()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	name, number := isletIdentityName(uid), strconv.Itoa(uid)
	for _, suffix := range []string{".user", ".group"} {
		target, err := root.Readlink(number + suffix)
		if !errors.Is(err, os.ErrNotExist) && (err != nil || target != name+suffix) {
			return errors.New("conflicting runtime identity alias")
		}
	}
	var result error
	for _, file := range []string{
		name + ".user", name + ".group", number + ".user", number + ".group",
		name + ":" + name + ".membership", name + ":kvm.membership", name + ":render.membership",
		name + ":" + agentipc.IsletsGroup + ".membership",
	} {
		if err := root.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}
