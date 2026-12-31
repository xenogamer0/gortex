package gitstate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zzet/gortex/internal/gitcmd"
)

// Git refreshes a copy of the index, so the checkout's own index lock is free
// while git hashes the files, and whatever another git command does to the
// index meanwhile is kept.
func TestRefreshRacyIndexLeavesTheIndexToOtherGitCommands(t *testing.T) {
	lockIndex := func(t *testing.T, repo string) {
		if err := os.WriteFile(filepath.Join(repo, ".git", "index.lock"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unlockIndex := func(t *testing.T, repo string) {
		if err := os.Remove(filepath.Join(repo, ".git", "index.lock")); err != nil {
			t.Fatal(err)
		}
	}
	stageFile := func(t *testing.T, repo string) {
		if err := os.WriteFile(filepath.Join(repo, "new.txt"), []byte("staged during the refresh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dirtyContentGit(t, repo, "add", "new.txt")
	}
	nothing := func(*testing.T, string) {}
	for _, tc := range []struct {
		name          string
		before, after func(*testing.T, string) // around git's refresh
		want          error
		staged        string
	}{
		{name: "index locked while git hashes", before: lockIndex, after: unlockIndex},
		{name: "index locked at the end", before: nothing, after: lockIndex, want: ErrIndexLocked},
		{name: "file staged while git hashes", before: stageFile, after: nothing, want: ErrIndexChanged, staged: "new.txt"},
		{name: "file staged at the end", before: nothing, after: stageFile, want: ErrIndexChanged, staged: "new.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := makeRacyIndexRepo(t, 20)
			s := dirtyContentSampler(t, repo)
			s.refreshRun = func(ctx context.Context, dir string, env []string, args ...string) ([]byte, error) {
				tc.before(t, repo)
				out, err := gitcmd.RunIndexRefresh(ctx, dir, env, args...)
				tc.after(t, repo)
				return out, err
			}
			_, after, ran, err := s.RefreshRacyIndex(t.Context())
			if !ran || !errors.Is(err, tc.want) {
				t.Fatalf("ran=%v err=%v, want %v", ran, err, tc.want)
			}
			// A git command that wrote the index may have healed it itself.
			if healed := !after.NeedsRefresh(); tc.staged == "" && healed != (tc.want == nil) {
				t.Fatalf("healed=%v with error %v: %+v", healed, tc.want, after)
			}
			if got := dirtyContentGit(t, repo, "diff", "--cached", "--name-only"); got != tc.staged {
				t.Fatalf("staged %q, want %q", got, tc.staged)
			}
			if left, _ := filepath.Glob(filepath.Join(repo, ".git", indexCopyPrefix+"*")); len(left) != 0 {
				t.Fatalf("copies left behind: %v", left)
			}
		})
	}
}
