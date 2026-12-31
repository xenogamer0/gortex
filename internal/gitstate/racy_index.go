package gitstate

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zzet/gortex/internal/gitcmd"
)

// A racily clean index is one whose entries git cannot trust by their stat
// data: an entry recorded in the same second as (or after) the index file was
// written might have been modified again within that second, so git re-reads
// and hashes its content on every status. When git writes such an index it
// also "smudges" those entries (records size 0) so the next reader hashes
// them. A checkout created by `git worktree add` or a checkout of many files
// in one second is born in that state.
//
// A reader that writes the index back (plain `git status` takes the index
// lock opportunistically) heals it once. This daemon never does: every
// working-copy sample runs `git --no-optional-locks status`, which refreshes
// in memory and discards the result, so a racily clean checkout paid a full
// content hash of every tracked file on every sample, forever — about 0.4 s
// per status on this repository, four statuses per edit.
//
// RacyIndex detects the state from the index file alone (no git), and
// RefreshRacyIndex heals it with one `git update-index -q --refresh` on a
// private copy of the index, which then replaces the index.

// RacyIndexReport is what a read of the checkout's index found.
type RacyIndexReport struct {
	// Known is false when the index could not be read or is in a form this
	// reader does not parse (a split index, an unknown version, a hash other
	// than SHA-1 or SHA-256); every field but Missing is then zero.
	Known bool
	// Missing reports a checkout without an index file: `git worktree add`
	// writes it after every other file of the new worktree.
	Missing bool
	// Written is when git last wrote the index file.
	Written time.Time
	// Entries is the number of index entries.
	Entries int
	// Smudged counts non-empty regular-file or symlink entries recorded with
	// size 0: git will hash their content on every status.
	Smudged int
	// Racy counts entries whose recorded modification time is not earlier
	// than the index file's own: git treats them as possibly changed.
	Racy int
}

// NeedsRefresh reports whether a refresh would save content hashing on every
// status.
func (r RacyIndexReport) NeedsRefresh() bool { return r.Known && (r.Smudged > 0 || r.Racy > 0) }

// racyIndexMaxBytes bounds the index this reader parses; a larger index is
// reported unknown rather than read.
const racyIndexMaxBytes = 256 << 20

// emptyBlobSHA1 and emptyBlobSHA256 name the empty blob: an entry of an empty
// file legitimately records size 0.
var (
	emptyBlobSHA1   = []byte{0xe6, 0x9d, 0xe2, 0x9b, 0xb2, 0xd1, 0xd6, 0x43, 0x4b, 0x8b, 0x29, 0xae, 0x77, 0x5a, 0xd8, 0xc2, 0xe4, 0x8c, 0x53, 0x91}
	emptyBlobSHA256 = []byte{0x47, 0x3a, 0x0f, 0x4c, 0x3b, 0xe8, 0xa9, 0x36, 0x81, 0xa2, 0x67, 0xe3, 0xb1, 0xe9, 0xa7, 0xdc, 0xda, 0x11, 0x85, 0x43, 0x6f, 0xe1, 0x41, 0xf7, 0x74, 0x91, 0x20, 0xa3, 0x03, 0x72, 0x18, 0x13}
)

// RacyIndex reads the checkout's index and reports its racily clean entries.
func (s *DirtySampler) RacyIndex() RacyIndexReport {
	if s == nil || s.root == "" {
		return RacyIndexReport{}
	}
	gitDir, commonDir, ok := s.gitDirs()
	if !ok {
		return RacyIndexReport{}
	}
	return readRacyIndex(filepath.Join(gitDir, "index"), repositoryHashSize(commonDir))
}

// repositoryHashSize is the object-id width the repository's config names.
func repositoryHashSize(commonDir string) int {
	raw, err := os.ReadFile(filepath.Join(commonDir, "config"))
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			key, value, found := strings.Cut(strings.TrimSpace(line), "=")
			if found && strings.EqualFold(strings.TrimSpace(key), "objectformat") &&
				strings.EqualFold(strings.TrimSpace(value), "sha256") {
				return 32
			}
		}
	}
	return 20
}

func readRacyIndex(path string, hashSize int) RacyIndexReport {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return RacyIndexReport{Missing: true}
	}
	if err != nil || info.Size() < 12 || info.Size() > racyIndexMaxBytes {
		return RacyIndexReport{}
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 12 || !bytes.Equal(data[:4], []byte("DIRC")) {
		return RacyIndexReport{}
	}
	version := binary.BigEndian.Uint32(data[4:8])
	if version < 2 || version > 4 {
		return RacyIndexReport{}
	}
	count := int(binary.BigEndian.Uint32(data[8:12]))
	indexSec := info.ModTime().Unix()
	emptyBlob := emptyBlobSHA1
	if hashSize == 32 {
		emptyBlob = emptyBlobSHA256
	}
	fixed := 40 + hashSize + 2 // stat fields, object id, flags
	report := RacyIndexReport{Entries: count, Written: info.ModTime()}
	offset := 12
	var previousPath []byte
	for i := 0; i < count; i++ {
		if offset+fixed > len(data) {
			return RacyIndexReport{}
		}
		entry := data[offset:]
		mtimeSec := int64(binary.BigEndian.Uint32(entry[8:12]))
		mode := binary.BigEndian.Uint32(entry[24:28])
		size := binary.BigEndian.Uint32(entry[36:40])
		oid := entry[40 : 40+hashSize]
		flags := binary.BigEndian.Uint16(entry[40+hashSize : fixed])
		header := fixed
		if flags&0x4000 != 0 {
			if version < 3 {
				return RacyIndexReport{}
			}
			header += 2
		}
		if offset+header > len(data) {
			return RacyIndexReport{}
		}
		rest := data[offset+header:]
		var consumed int
		if version == 4 {
			strip, n := binary.Uvarint(rest)
			if n <= 0 || int(strip) > len(previousPath) {
				return RacyIndexReport{}
			}
			end := bytes.IndexByte(rest[n:], 0)
			if end < 0 {
				return RacyIndexReport{}
			}
			current := append(append([]byte(nil), previousPath[:len(previousPath)-int(strip)]...), rest[n:n+end]...)
			previousPath = current
			consumed = header + n + end + 1
		} else {
			end := bytes.IndexByte(rest, 0)
			if end < 0 {
				return RacyIndexReport{}
			}
			consumed = (header + end + 8) &^ 7 // NUL-padded to a multiple of eight
		}
		offset += consumed
		kind := mode & 0o170000
		if kind != 0o100000 && kind != 0o120000 {
			continue // gitlinks carry no content stat worth refreshing
		}
		if size == 0 && !bytes.Equal(oid, emptyBlob) {
			report.Smudged++
		}
		if mtimeSec >= indexSec {
			report.Racy++
		}
	}
	// Extensions follow the entries, then the trailing checksum. A split index
	// ("link") keeps its entries in a shared index this reader does not
	// follow, so its report would be incomplete.
	for offset+8 <= len(data)-hashSize {
		signature := data[offset : offset+4]
		length := int(binary.BigEndian.Uint32(data[offset+4 : offset+8]))
		if bytes.Equal(signature, []byte("link")) {
			return RacyIndexReport{}
		}
		if length < 0 || offset+8+length > len(data) {
			return RacyIndexReport{}
		}
		offset += 8 + length
	}
	report.Known = true
	return report
}

// ErrIndexLocked is a refresh skipped because another process holds the
// checkout's index lock; the caller retries at its next activation.
var ErrIndexLocked = errors.New("gitstate: the checkout's index is locked by another process")

// ErrIndexChanged is a refresh discarded because git wrote the checkout's
// index while its copy was refreshed; the caller retries later.
var ErrIndexChanged = errors.New("gitstate: git wrote the checkout's index during its refresh")

// ErrRefreshYielded is a refresh skipped because an urgent sample (an
// edit's) was waiting for, or holding, the sampler.
var ErrRefreshYielded = errors.New("gitstate: index refresh yielded to an urgent sample")

// UrgentBusy reports whether an urgent sample (an edit's) is waiting for or
// holding this sampler's lease.
func (s *DirtySampler) UrgentBusy() bool {
	return s != nil && (s.urgentWaiting.Load() > 0 || s.urgentActive.Load() > 0)
}

// racyRefreshTimeout bounds one refresh.
const racyRefreshTimeout = 30 * time.Second

// RefreshRacyIndex heals a racily clean index: when RacyIndex reports that a
// refresh would help, it runs `git update-index -q --refresh`. A locked index
// is not waited for (ErrIndexLocked); the caller retries at its next
// activation. It reports the index before and after, and whether it ran.
//
// Git hashes the content of every racily clean entry under the lock of the
// index it refreshes, and a git command that writes the index fails when it
// finds it locked. So git refreshes a private copy, and the checkout's own
// lock is held only to put the copy in the index's place, unless git wrote the
// index meanwhile (ErrIndexChanged).
//
// It does not take the sampling lease: the refreshed index is renamed over the
// old one, so a status (which reads the index without writing it) running
// beside it reads one index or the other, never a torn one, and the refresh
// never makes a sample wait. It
// does not start while an edit's (urgent) sample waits for or holds the
// sampler (ErrRefreshYielded).
func (s *DirtySampler) RefreshRacyIndex(ctx context.Context) (before, after RacyIndexReport, ran bool, err error) {
	before = s.RacyIndex()
	if !before.NeedsRefresh() {
		return before, before, false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, racyRefreshTimeout)
	defer cancel()
	if s.UrgentBusy() {
		return before, before, false, ErrRefreshYielded
	}
	// Known: NeedsRefresh was read from this directory's index.
	gitDir, _, _ := s.gitDirs()
	// Git locks and replaces the file a symlinked index points to.
	index, err := filepath.EvalSymlinks(filepath.Join(gitDir, "index"))
	if err != nil {
		return before, before, false, fmt.Errorf("gitstate: refresh index in %s: %w", s.root, err)
	}
	if _, statErr := os.Lstat(index + ".lock"); statErr == nil {
		return before, before, false, ErrIndexLocked
	}
	err = s.refreshIndexCopy(ctx, index)
	after = s.RacyIndex()
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = ctxErr
	}
	if err != nil && !errors.Is(err, ErrIndexLocked) && !errors.Is(err, ErrIndexChanged) {
		err = fmt.Errorf("gitstate: refresh index in %s: %w", s.root, err)
	}
	return before, after, true, err
}

// indexCopyPrefix names the private copies beside the index they are made of,
// so that one can be renamed over it.
const indexCopyPrefix = "index.gortex-"

// refreshIndexCopy refreshes a copy of index and puts it in index's place.
func (s *DirtySampler) refreshIndexCopy(ctx context.Context, index string) error {
	copied, unrefreshed, original, err := copyIndex(index)
	if err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(copied)
		_ = os.Remove(copied + ".lock") // left by a killed git
	}()
	run := s.refreshRun
	if run == nil {
		run = func(ctx context.Context, dir string, _ []string, args ...string) ([]byte, error) {
			return s.run(ctx, dir, args...)
		}
	}
	env := append(os.Environ(), "GIT_INDEX_FILE="+copied)
	out, err := run(gitcmd.WithClass(ctx, gitcmd.Background), s.root, env, "update-index", "-q", "--refresh")
	// update-index exits 1 when some paths need an update (they are
	// modified); the stat data of every other entry was written back.
	if err != nil && exitCode(err) != 1 {
		return fmt.Errorf("%w (%s)", err, bytes.TrimSpace(out))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	refreshed, err := os.Lstat(copied)
	if err != nil {
		return err
	}
	if os.SameFile(unrefreshed, refreshed) {
		return nil // git had nothing to write back
	}
	return replaceIndex(index, original, copied)
}

// copyIndex copies index to a new file beside it, with the index's own
// modification time: git compares the entries' times with it to tell which
// ones are racily clean. made and original identify the copy and the index that
// was copied. Both are read from the open files: on Windows, os.SameFile looks
// up a file described by its path only when it compares, so it would find the
// file that replaced it.
func copyIndex(index string) (copied string, made, original os.FileInfo, err error) {
	source, err := os.Open(index)
	if err != nil {
		return "", nil, nil, err
	}
	defer func() { _ = source.Close() }()
	if original, err = source.Stat(); err != nil {
		return "", nil, nil, err
	}
	target, err := os.CreateTemp(filepath.Dir(index), indexCopyPrefix+"*")
	if err != nil {
		return "", nil, nil, err
	}
	if _, err = io.Copy(target, source); err == nil {
		made, err = target.Stat()
	}
	if closeErr := target.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chtimes(target.Name(), original.ModTime(), original.ModTime())
	}
	if err != nil {
		_ = os.Remove(target.Name())
		return "", nil, nil, err
	}
	return target.Name(), made, original, nil
}

// replaceIndex renames refreshed over index under git's own index lock, if
// index is still the file original describes.
func replaceIndex(index string, original os.FileInfo, refreshed string) error {
	lock := index + ".lock"
	held, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if errors.Is(err, os.ErrExist) {
		return ErrIndexLocked
	}
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(lock) }()
	if err := held.Close(); err != nil {
		return err
	}
	current, err := os.Lstat(index)
	if err != nil {
		return err
	}
	if !os.SameFile(original, current) || current.Size() != original.Size() || !current.ModTime().Equal(original.ModTime()) {
		return ErrIndexChanged
	}
	return os.Rename(refreshed, index)
}

func indexLocked(gitDir string, resolved bool) bool {
	if !resolved {
		return false
	}
	_, err := os.Lstat(filepath.Join(gitDir, "index.lock"))
	return err == nil
}
