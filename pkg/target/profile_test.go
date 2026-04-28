package target

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad(t *testing.T) {
	repoRoot := t.TempDir()
	profilePath := filepath.Join(repoRoot, ".ralphex", "target.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(profilePath), 0o700))
	require.NoError(t, os.WriteFile(profilePath, []byte(`
name: router-a
scope: lab target
rootfs_path: targets/router/rootfs
ghidra_project: /opt/ghidra/router.gpr
interfaces:
  - name: uart0
    type: serial
    device: /dev/ttyUSB0
    baud: 115200
  - name: lan
    type: network
    host: 192.168.56.20
    ports: [22, 80]
`), 0o600))

	profile, err := Load(".ralphex/target.yaml", repoRoot)
	require.NoError(t, err)

	assert.Equal(t, "router-a", profile.Name)
	assert.Equal(t, filepath.Join(repoRoot, "targets/router/rootfs"), profile.RootFSPath)
	assert.Equal(t, "/opt/ghidra/router.gpr", profile.GhidraProject)
	assert.Contains(t, profile.RenderInterfaces(), "uart0 (serial) device=/dev/ttyUSB0 baud=115200")
	assert.Contains(t, profile.RenderInterfaces(), "lan (network) host=192.168.56.20 ports=22,80")
}

func TestLoad_Validation(t *testing.T) {
	repoRoot := t.TempDir()
	profilePath := filepath.Join(repoRoot, "target.yaml")
	require.NoError(t, os.WriteFile(profilePath, []byte("scope: lab\n"), 0o600))

	_, err := Load(profilePath, repoRoot)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "name is required")
}
