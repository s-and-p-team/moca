//go:build linux

package guestagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// scopeViewEnv names the root-only file that tells the lease shim to build a command's view (scope_view.go)
// before it drops to the exec identity. The shim reads it, removes it and unsets the variable, so neither the
// file nor the variable reaches the command.
const scopeViewEnv = "MOCA_SCOPE_VIEW"

// viewTmp is where the agent makes a scoped command's own folder: the guest's /tmp, its only writable place
// outside the workspace (its /run is on the read-only rootfs, found on the KVM host). The folder is made
// exclusively, root's, mode 0700, so the exec identity can neither read the plan in it nor have put anything
// there first; it holds the plan and the mount point of the view's tmpfs, and is removed after the command.
const viewTmp = "/tmp"

// viewSpec is what the agent hands the shim: the workspace root, its exec identity, the plan, and Base, where
// the shim mounts the root-only tmpfs that holds the overlay's upper and work layers (gone with the command's
// mount namespace).
type viewSpec struct {
	Root string   `json:"root"`
	UID  int      `json:"uid"`
	GID  int      `json:"gid"`
	Plan viewPlan `json:"plan"`
	Base string   `json:"base"`
	// Upper and Work are the overlay's upper and work layers, in the agent's own root-only folder (not in the
	// shim's tmpfs, which goes with the command's mount namespace), so the agent can apply a granted file's change
	// after the command (applyFileWrites). Empty: both are made in the tmpfs at Base.
	Upper string `json:"upper,omitempty"`
	Work  string `json:"work,omitempty"`
}

var viewSeq atomic.Int64

// runView runs a scoped command (Request.Hide, .Read, .Write) in its own view of the workspace. The order is
// the safety:
//   - remount the workspace nodev,nosuid and hand it to the exec identity, as #248 and a lease do;
//   - make each missing path that the scope names exactly as writable (a granted new file or folder), so a bind
//     can carry it to the workspace; it is removed afterwards if the command left it empty;
//   - plan the view (planView) from the real workspace;
//   - start the lease shim in a new mount namespace: as root, it builds the view (buildView) over /workspace,
//     then drops to the exec identity (no capabilities, no_new_privs, seccomp), so it cannot undo a mount.
//
// It fails closed: an image with no exec identity, or any step before the command, refuses the command.
func (a *Agent) runView(req Request, stdin []byte, w *frameWriter) (End, error) {
	lo := a.opts.Lease
	if lo.CgroupRoot == "" {
		return End{}, errors.New("guest-agent: scope: this guest has no exec identity (lease-v1), so it cannot scope a command")
	}
	root := a.opts.WorkDir
	steps := map[string]int64{} // the command's steps, in microseconds, for the host's timing log (#277)
	mark := time.Now()
	step := func(name string) {
		now := time.Now()
		steps[name] = now.Sub(mark).Microseconds()
		mark = now
	}
	if err := remountNoDevNoSuid(root); err != nil {
		return End{}, fmt.Errorf("guest-agent: scope: remount workspace nodev,nosuid: %w", err)
	}
	step("remount")
	created, err := makeGrantedPaths(root, req.Write, lo.UID, lo.GID)
	defer func() { removeIfUntouched(root, created) }()
	if err != nil {
		return End{}, fmt.Errorf("guest-agent: scope: make the granted paths: %w", err)
	}
	// One walk (aiac-intent #276): the ownership pass and the listing the plan is made from. The pass is skipped
	// when the host vouches that the workspace is as the last scoped command left it (WorkspaceNormalised).
	entries, err := scopedWorkspaceEntries(root, lo.UID, lo.GID, !req.WorkspaceNormalised)
	if err != nil {
		return End{}, fmt.Errorf("guest-agent: scope: %w", err)
	}
	step("walk")
	plan := planView(entries, req.Hide, req.Read, req.Write)
	step("plan")
	dir, err := makeViewDir()
	if err != nil {
		return End{}, fmt.Errorf("guest-agent: scope: %w", err)
	}
	defer os.RemoveAll(dir)
	upper, work, err := makeOverlayLayers(dir)
	if err != nil {
		return End{}, fmt.Errorf("guest-agent: scope: %w", err)
	}
	files := writableFiles(root, plan.Write)
	spec, err := writeViewSpec(dir, viewSpec{Root: root, UID: lo.UID, GID: lo.GID, Plan: plan, Base: filepath.Join(dir, "view"),
		Upper: upper, Work: work})
	if err != nil {
		return End{}, fmt.Errorf("guest-agent: scope: %w", err)
	}
	// No log line here: the guest's log is its serial console, and one line cost each scoped command about 6 ms
	// (aiac-intent #277). The steps reach the host in End.ScopeUs instead.
	step("spec")
	end, runErr := a.runAsExecUserIn(req, stdin, w, spec)
	ran := time.Now()
	// The shim's start and its view's build, from the times it left in the view's folder (shimTiming).
	if t, err := readShimTiming(dir); err == nil && t.Start >= mark.UnixNano() && t.ViewDone >= t.Start && ran.UnixNano() >= t.ViewDone {
		steps["shim_start"] = (t.Start - mark.UnixNano()) / 1000
		steps["view"] = (t.ViewDone - t.Start) / 1000
		steps["command"] = (ran.UnixNano() - t.ViewDone) / 1000
	} else {
		steps["shim_and_command"] = ran.Sub(mark).Microseconds()
	}
	mark = ran
	// A granted file's change, its removal included, is in the overlay's upper layer: it goes to the workspace now.
	if err := applyFileWrites(root, upper, files, lo.UID, lo.GID); err != nil && runErr == nil {
		runErr = fmt.Errorf("guest-agent: scope: apply the command's writes: %w", err)
	}
	step("apply")
	// The command's own writes are in the workspace's page cache; the host's sync ran inside the command's view.
	unix.Sync()
	step("sync")
	end.ScopeUs = steps
	return end, runErr
}

// scopedWorkspaceEntries lists every path under root (the #248 store excluded), relative and slash-separated,
// in one walk; with normalise, the same walk hands each entry of the workspace's own filesystem to uid:gid
// (normaliseEntry, as normaliseWorkspace does), and a removed device node is not listed. A directory on another
// filesystem is listed with everything under it, as workspaceEntries lists it, but nothing under it is
// normalised, as normaliseWorkspace skips it.
func scopedWorkspaceEntries(root string, uid, gid int, normalise bool) ([]viewEntry, error) {
	var entries []viewEntry
	var rootDev uint64
	first := true
	foreign := "" // the top of a directory on another filesystem, while the walk is under it
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("list the workspace: %s: %w", p, err)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == scopeStore {
			return fs.SkipDir
		}
		if normalise {
			if foreign != "" && !strings.HasPrefix(p, foreign+string(filepath.Separator)) {
				foreign = ""
			}
			if foreign == "" {
				var st unix.Stat_t
				if err := unix.Lstat(p, &st); err != nil {
					return fmt.Errorf("normalise workspace: %s: %w", p, err)
				}
				if first {
					rootDev, first = uint64(st.Dev), false
				}
				if uint64(st.Dev) != rootDev {
					if d.IsDir() {
						foreign = p
					}
				} else if gone, err := normaliseEntry(p, &st, uid, gid); err != nil {
					return err
				} else if gone {
					return nil
				}
			}
		}
		if rel == "." {
			return nil
		}
		entries = append(entries, viewEntry{Rel: rel, Dir: d.IsDir()})
		return nil
	})
	return entries, err
}

// workspaceEntries lists every path under root (the #248 store excluded), relative and slash-separated.
func workspaceEntries(root string) ([]viewEntry, error) {
	var entries []viewEntry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == scopeStore {
			return fs.SkipDir
		}
		entries = append(entries, viewEntry{Rel: rel, Dir: d.IsDir()})
		return nil
	})
	return entries, err
}

// createdPath is a path runView made for a granted write, and how it looked when made.
type createdPath struct {
	Rel   string
	Dir   bool
	Mtime unix.Timespec
}

// makeGrantedPaths makes each missing path that a write pattern names exactly (`notes.md`), or the folder of a
// pattern that covers one whole (`docs/**`), when its parent exists: an empty file or folder of the exec
// identity, which a bind then carries to the workspace. Patterns with a wildcard before their end are left as
// they are (a new file that only a wildcard matches stays in the command's view, and is discarded).
func makeGrantedPaths(root string, write []string, uid, gid int) ([]createdPath, error) {
	var made []createdPath
	for _, p := range write {
		rel, dir := strings.Trim(p, "/"), false
		if strings.HasSuffix(rel, "/**") {
			rel, dir = strings.TrimSuffix(rel, "/**"), true
		}
		if rel == "" || rel == "**" || strings.ContainsAny(rel, "*?[") || strings.Contains(rel, "..") {
			continue
		}
		full := filepath.Join(root, filepath.FromSlash(rel))
		if _, err := os.Lstat(full); err == nil {
			continue
		}
		if st, err := os.Lstat(filepath.Dir(full)); err != nil || !st.IsDir() {
			continue // Its parent is not there: nothing to make.
		}
		parentFD, err := unix.Openat2(unix.AT_FDCWD, filepath.Dir(full), &unix.OpenHow{
			Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
		if err != nil {
			continue // A symlinked parent: leave it.
		}
		base := filepath.Base(full)
		if dir {
			err = unix.Mkdirat(parentFD, base, 0o2775)
		} else {
			var fd int
			fd, err = unix.Openat(parentFD, base, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o664)
			if err == nil {
				unix.Close(fd)
			}
		}
		if err == nil {
			err = unix.Fchownat(parentFD, base, uid, gid, unix.AT_SYMLINK_NOFOLLOW)
		}
		var st unix.Stat_t
		if err == nil {
			err = unix.Fstatat(parentFD, base, &st, unix.AT_SYMLINK_NOFOLLOW)
		}
		unix.Close(parentFD)
		if err != nil {
			return made, fmt.Errorf("make %s: %w", rel, err)
		}
		made = append(made, createdPath{Rel: rel, Dir: dir, Mtime: st.Mtim})
	}
	return made, nil
}

// removeIfUntouched removes each path makeGrantedPaths made that the command left as it was made: an empty
// file with its first mtime, or an empty folder. A path the command wrote stays.
func removeIfUntouched(root string, made []createdPath) {
	for i := len(made) - 1; i >= 0; i-- {
		c := made[i]
		full := filepath.Join(root, filepath.FromSlash(c.Rel))
		var st unix.Stat_t
		if err := unix.Lstat(full, &st); err != nil {
			continue
		}
		if c.Dir {
			_ = unix.Rmdir(full) // Fails, as it should, when the command put something in it.
		} else if st.Mode&unix.S_IFMT == unix.S_IFREG && st.Size == 0 && st.Mtim == c.Mtime {
			_ = unix.Unlink(full)
		}
	}
}

// makeViewDir makes a scoped command's own folder in viewTmp: exclusively (a path already there is refused, so
// nothing the exec identity made can be taken for it), root's, mode 0700.
func makeViewDir() (string, error) {
	dir := filepath.Join(viewTmp, "moca-scope-"+strconv.Itoa(os.Getpid())+"-"+strconv.FormatInt(viewSeq.Add(1), 10))
	if err := unix.Mkdir(dir, 0o700); err != nil {
		return "", fmt.Errorf("make the view's folder: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return "", err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0o777 != 0o700 {
		return "", fmt.Errorf("the view's folder %s is not root's own", dir)
	}
	return dir, nil
}

// writeViewSpec writes spec to a root-only file in dir and returns its path.
func writeViewSpec(dir string, spec viewSpec) (string, error) {
	data, err := json.Marshal(spec)
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		return "", fmt.Errorf("write the view's plan: %w", err)
	}
	return p, nil
}

// buildViewFromEnv is the shim's first step for a scoped command: when scopeViewEnv names a plan, build the
// view, enter it, and remove the plan and the variable. It runs as root, before the privilege drop, in the
// fresh mount namespace the agent started the shim in.
func buildViewFromEnv() error {
	p := os.Getenv(scopeViewEnv)
	if p == "" {
		return nil
	}
	defer func() {
		writeShimTiming(filepath.Dir(p), shimTiming{Start: shimStart.UnixNano(), ViewDone: time.Now().UnixNano()})
	}()
	if err := os.Unsetenv(scopeViewEnv); err != nil {
		return err
	}
	data, err := os.ReadFile(p)
	_ = os.Remove(p)
	if err != nil {
		return err
	}
	var spec viewSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return err
	}
	return buildView(spec)
}

// buildView builds the command's view of spec.Root, in this process's own mount namespace:
//   - every mount private, so nothing here reaches the agent's namespace;
//   - a root-only tmpfs at spec.Base holding the overlay's upper and work layers;
//   - the real workspace bound at spec.Base/real (the overlay's lower layer, and the source of every bind);
//   - a whiteout in the upper layer for each hidden path, so it is absent;
//   - the overlay over the workspace root, nodev,nosuid: a write there goes to the tmpfs, gone with the command;
//   - a read-write bind of each writable path, and a read-only bind of each read-only one, from the real copy;
//   - the real copy detached, and the process moved into the view.
func buildView(spec viewSpec) error {
	root := spec.Root
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make the mounts private: %w", err)
	}
	base := spec.Base
	if err := os.Mkdir(base, 0o700); err != nil {
		return err
	}
	if err := unix.Mount("moca-view", base, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0700"); err != nil {
		return fmt.Errorf("mount the view's tmpfs: %w", err)
	}
	real, upper, work := base+"/real", base+"/upper", base+"/work"
	mk := []string{real, upper, work}
	if spec.Upper != "" && spec.Work != "" {
		upper, work, mk = spec.Upper, spec.Work, []string{real}
	}
	for _, d := range mk {
		if err := os.Mkdir(d, 0o700); err != nil {
			return err
		}
	}
	if err := unix.Mount(root, real, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind the real workspace: %w", err)
	}
	// The upper layer's root and folders take the real ones' owner and mode, which the merged folders show.
	if err := mirrorDir(real, upper); err != nil {
		return err
	}
	for _, rel := range spec.Plan.Whiteouts {
		if err := whiteout(real, upper, rel); err != nil {
			return fmt.Errorf("hide %s: %w", rel, err)
		}
	}
	opts := "lowerdir=" + real + ",upperdir=" + upper + ",workdir=" + work
	if err := unix.Mount("overlay", root, "overlay", unix.MS_NOSUID|unix.MS_NODEV, opts); err != nil {
		return fmt.Errorf("mount the overlay: %w", err)
	}
	for _, rel := range spec.Plan.Write {
		// A granted file is not bound: a bound file is a mount point, which the command could change but never
		// remove or rename ("device or resource busy"). Its change goes to the overlay's upper layer, and the agent
		// applies it to the workspace when the command ends (applyFileWrites). A granted folder is bound whole.
		if spec.Upper != "" && rel != "." {
			if st, err := os.Lstat(filepath.Join(real, filepath.FromSlash(rel))); err == nil && !st.IsDir() {
				continue
			}
		}
		if err := bindInView(real, root, rel, false); err != nil {
			return fmt.Errorf("bind %s read-write: %w", rel, err)
		}
	}
	for _, rel := range spec.Plan.Read {
		if err := bindInView(real, root, rel, true); err != nil {
			return fmt.Errorf("bind %s read-only: %w", rel, err)
		}
	}
	if err := unix.Unmount(real, unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detach the real workspace: %w", err)
	}
	// The process's working folder is still the real one, under the overlay: move into the view.
	return unix.Chdir(root)
}

// bindInView binds real/rel over root/rel, read-only when ro. "." is the whole workspace.
func bindInView(real, root, rel string, ro bool) error {
	src, dst := real, root
	if rel != "." {
		src, dst = filepath.Join(real, filepath.FromSlash(rel)), filepath.Join(root, filepath.FromSlash(rel))
	}
	if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	if !ro {
		return nil
	}
	return unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, "")
}

// whiteout makes rel absent from the overlay: its parent folders in upper (mirroring the real ones) and a
// whiteout, a 0:0 character device, at its place.
func whiteout(real, upper, rel string) error {
	segs := strings.Split(rel, "/")
	for i := 1; i < len(segs); i++ {
		dir := strings.Join(segs[:i], "/")
		u := filepath.Join(upper, filepath.FromSlash(dir))
		if _, err := os.Lstat(u); err == nil {
			continue
		}
		if err := os.Mkdir(u, 0o700); err != nil {
			return err
		}
		if err := mirrorDir(filepath.Join(real, filepath.FromSlash(dir)), u); err != nil {
			return err
		}
	}
	return unix.Mknod(filepath.Join(upper, filepath.FromSlash(rel)), unix.S_IFCHR|0o000, 0)
}

// mirrorDir gives dst the owner and mode of src.
func mirrorDir(src, dst string) error {
	var st unix.Stat_t
	if err := unix.Lstat(src, &st); err != nil {
		return err
	}
	if err := unix.Lchown(dst, int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	return unix.Chmod(dst, st.Mode&0o7777)
}

// runAsExecUserIn is runAsExecUser for a scoped command: the shim starts in a new mount namespace, and builds
// the view the plan at spec describes before it drops to the exec identity.
func (a *Agent) runAsExecUserIn(req Request, stdin []byte, w *frameWriter, spec string) (End, error) {
	return a.runAsExecUserWith(req, stdin, w, func(attr *syscall.SysProcAttr, env []string) []string {
		attr.Unshareflags |= unix.CLONE_NEWNS
		return append(env, scopeViewEnv+"="+spec)
	})
}

// shimStart is when this process started as the shim (ShimMain), for a scoped command's timing (#277).
var shimStart = time.Now()

// shimTiming is what the shim leaves in the view's root-only folder for the agent: when it started, and when
// the view was built, in nanoseconds of the guest's clock.
type shimTiming struct {
	Start    int64 `json:"start"`
	ViewDone int64 `json:"view_done"`
}

const shimTimingFile = "timing.json"

// writeShimTiming writes t into dir, the view's folder, while the shim is still root; a failure only loses the
// timing.
func writeShimTiming(dir string, t shimTiming) {
	data, err := json.Marshal(t)
	if err == nil {
		_ = os.WriteFile(filepath.Join(dir, shimTimingFile), data, 0o600)
	}
}

func readShimTiming(dir string) (shimTiming, error) {
	var t shimTiming
	data, err := os.ReadFile(filepath.Join(dir, shimTimingFile))
	if err == nil {
		err = json.Unmarshal(data, &t)
	}
	return t, err
}

// makeOverlayLayers makes the overlay's upper and work layers in dir, the scoped command's own root-only folder.
func makeOverlayLayers(dir string) (upper, work string, err error) {
	upper, work = filepath.Join(dir, "upper"), filepath.Join(dir, "work")
	for _, d := range []string{upper, work} {
		if err := unix.Mkdir(d, 0o700); err != nil {
			return "", "", fmt.Errorf("make the overlay's layer %s: %w", d, err)
		}
	}
	return upper, work, nil
}

// writableFiles is the plan's writable paths that are not folders in the workspace: a file there, or a file the
// command may make (makeGrantedPaths made it, empty). These are applied after the command, not bound.
func writableFiles(root string, write []string) []string {
	var files []string
	for _, rel := range write {
		if rel == "." {
			continue
		}
		if st, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel))); err == nil && !st.IsDir() {
			files = append(files, rel)
		}
	}
	return files
}

// applyFileWrites applies to the workspace what the command did to each granted file, as the overlay's upper
// layer holds it: a whiteout (a 0:0 character device) removes the file, a regular file replaces it (written beside
// it and renamed over it, the exec identity's, with the command's mode), and no entry leaves it as it was. Every
// path is resolved beneath root with no symlink, so the command cannot point a write elsewhere.
func applyFileWrites(root, upper string, files []string, uid, gid int) error {
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(rootFD)
	var errs []error
	for _, rel := range files {
		if err := applyFileWrite(rootFD, upper, rel, uid, gid); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rel, err))
		}
	}
	return errors.Join(errs...)
}

func applyFileWrite(rootFD int, upper, rel string, uid, gid int) error {
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(upper, filepath.FromSlash(rel)), &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil // The command left it as it was.
		}
		return err
	}
	dir, base := filepath.Dir(filepath.FromSlash(rel)), filepath.Base(rel)
	parentFD, err := unix.Openat2(rootFD, dir, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFCHR:
		if st.Rdev != 0 {
			return fmt.Errorf("a device in the upper layer, not a whiteout")
		}
		if err := unix.Unlinkat(parentFD, base, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		return nil
	case unix.S_IFREG:
		src, err := os.Open(filepath.Join(upper, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		defer src.Close()
		tmp := "." + base + ".moca-apply"
		fd, err := unix.Openat(parentFD, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			return err
		}
		dst := os.NewFile(uintptr(fd), tmp)
		_, err = io.Copy(dst, src)
		if err == nil {
			err = dst.Chown(uid, gid)
		}
		if err == nil {
			err = dst.Chmod(os.FileMode(st.Mode & 0o777))
		}
		if cerr := dst.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = unix.Renameat(parentFD, tmp, parentFD, base)
		}
		if err != nil {
			_ = unix.Unlinkat(parentFD, tmp, 0)
		}
		return err
	default:
		return nil // A folder or a link in its place: not a file's change, and not applied.
	}
}
