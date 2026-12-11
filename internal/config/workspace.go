// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
	"github.com/HanselGray/wiz-graph-client/internal/securefs"
	"github.com/HanselGray/wiz-graph-client/internal/strictjson"
)

// Workspace root.  `wiz-graph-client init --workspace <absolute path>` writes workspace_root once into config.json in
// the state directory (~/.wiz unless WIZ_TOKEN_CACHE moves it), under the private-file file rules.  Every run reads it.  It is
// not overridable per run from the CLI or the environment.  The same file may carry the optional network settings proxy_url,
// ca_file and strict_network (see network.go); init keeps them when it rewrites the file.
const (
	configFile         = "config.json"
	maxConfigBytes     = 64 * 1024
	workspaceConfigVer = 1
)

type workspaceFile struct {
	Version       int    `json:"version"`
	WorkspaceRoot string `json:"workspace_root,omitempty"`
	ProxyURL      string `json:"proxy_url,omitempty"`
	CAFile        string `json:"ca_file,omitempty"`
	Strict        bool   `json:"strict_network,omitempty"`
}

// readConfig reads and checks config.json.  found is false when the file does not exist.
func readConfig() (wf workspaceFile, found bool, err error) {
	path, err := WorkspaceConfigPath()
	if err != nil {
		return wf, false, err
	}
	data, found, err := securefs.ReadPrivateFile(path, maxConfigBytes, "workspace config")
	if err != nil || !found {
		return wf, false, err
	}
	if err := strictjson.Validate(data, 4); err != nil {
		return wf, false, wizerr.New(wizerr.ConfigInvalid, "the workspace config is not valid JSON; run: wiz-graph-client init --workspace <absolute path>")
	}
	if err := json.Unmarshal(data, &wf); err != nil || wf.Version != workspaceConfigVer {
		return wf, false, wizerr.New(wizerr.ConfigInvalid, "the workspace config is not recognised; run: wiz-graph-client init --workspace <absolute path>")
	}
	return wf, true, nil
}

// WorkspaceConfigPath is the config.json location.
func WorkspaceConfigPath() (string, error) {
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, configFile), nil
}

// ResolveWorkspace validates root: absolute, an existing directory, symlinks resolved, not the filesystem root and
// not inside the state directory (tokens and locks live there).  It returns the resolved path.
func ResolveWorkspace(root string) (string, error) {
	if root == "" || !filepath.IsAbs(root) {
		return "", wizerr.New(wizerr.ConfigInvalid, "workspace root must be an absolute path: "+sanitize.String(root, 120))
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", wizerr.New(wizerr.ConfigInvalid, "workspace root cannot be resolved: "+sanitize.String(root, 120))
	}
	return checkResolvedWorkspace(filepath.Clean(resolved), root)
}

// checkResolvedWorkspace applies the checks that do not involve symlink resolution of the workspace path itself to a path that
// is already resolved: an existing directory, not the filesystem root, not containing or inside the state directory.
func checkResolvedWorkspace(resolved, root string) (string, error) {
	fi, err := os.Stat(resolved)
	if err != nil || !fi.IsDir() {
		return "", wizerr.New(wizerr.ConfigInvalid, "workspace root is not a directory: "+sanitize.String(root, 120))
	}
	if resolved == string(filepath.Separator) {
		return "", wizerr.New(wizerr.ConfigInvalid, "workspace root must not be the filesystem root")
	}
	state, err := StateDir()
	if err != nil {
		return "", err
	}
	if st, serr := filepath.EvalSymlinks(state); serr == nil {
		state = st
	}
	if within(resolved, state) || within(state, resolved) {
		return "", wizerr.New(wizerr.ConfigInvalid, "workspace root must not contain or sit inside the token directory")
	}
	return resolved, nil
}

// within reports whether path is dir or below it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// SaveWorkspace validates root and writes it to config.json.  It returns the resolved root.
func SaveWorkspace(root string) (string, error) {
	resolved, err := ResolveWorkspace(root)
	if err != nil {
		return "", err
	}
	path, err := WorkspaceConfigPath()
	if err != nil {
		return "", err
	}
	// keep the network settings of an existing file; an unreadable or invalid file is replaced, as before
	wf, found, rerr := readConfig()
	if rerr != nil || !found {
		wf = workspaceFile{}
	}
	wf.Version, wf.WorkspaceRoot = workspaceConfigVer, resolved
	data, err := json.MarshalIndent(wf, "", "  ")
	if err != nil {
		return "", wizerr.New(wizerr.Internal, "cannot encode the workspace config")
	}
	if err := securefs.WritePrivateFile(path, append(data, '\n'), "workspace config"); err != nil {
		return "", err
	}
	return resolved, nil
}

// LoadWorkspace reads and re-validates the configured workspace root.
func LoadWorkspace() (string, error) {
	wf, found, err := readConfig()
	if err != nil {
		return "", err
	}
	if !found || wf.WorkspaceRoot == "" {
		return "", wizerr.New(wizerr.ConfigInvalid, "no workspace is configured; run: wiz-graph-client init --workspace <absolute path>")
	}
	// wiz-graph-client init stored a path with every symlink already resolved.  If resolving it now gives a different path, the
	// directory was moved or replaced by a symlink since; following it would silently move the input root, so refuse.
	stored := wf.WorkspaceRoot
	if stored == "" || !filepath.IsAbs(stored) || filepath.Clean(stored) != stored {
		return "", wizerr.New(wizerr.ConfigInvalid, "the workspace config is not recognised; run: wiz-graph-client init --workspace <absolute path>")
	}
	if now, rerr := filepath.EvalSymlinks(stored); rerr != nil || now != stored {
		return "", wizerr.New(wizerr.ConfigInvalid, "the configured workspace path is now a symlink or has moved; check it, then run: wiz-graph-client init --workspace <absolute path>")
	}
	// The stored path itself is returned, not a fresh EvalSymlinks result: re-resolving here would let a swap that lands between
	// the check above and this line move the root.
	return checkResolvedWorkspace(stored, stored)
}
