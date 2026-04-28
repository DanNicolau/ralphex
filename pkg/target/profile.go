// Package target loads hardware target metadata for pentest workflows.
package target

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Profile describes an authorized hardware target and the interfaces available
// to the harness.
type Profile struct {
	Name          string      `yaml:"name"`
	Scope         string      `yaml:"scope"`
	RootFSPath    string      `yaml:"rootfs_path"`
	GhidraProject string      `yaml:"ghidra_project"`
	Interfaces    []Interface `yaml:"interfaces"`
	Notes         string      `yaml:"notes"`

	Path string `yaml:"-"`
}

// Interface describes one way to reach or observe the target.
type Interface struct {
	Name   string `yaml:"name"`
	Type   string `yaml:"type"`
	Device string `yaml:"device"`
	Baud   int    `yaml:"baud"`
	Host   string `yaml:"host"`
	Ports  []int  `yaml:"ports"`
	Notes  string `yaml:"notes"`
}

// Load reads a target profile. Relative paths in the profile are resolved from
// repoRoot so prompts receive stable paths regardless of the current directory.
func Load(path, repoRoot string) (*Profile, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("target profile path is empty")
	}
	if repoRoot == "" {
		repoRoot = "."
	}

	resolvedPath := resolvePath(path, repoRoot)
	data, err := os.ReadFile(resolvedPath) //nolint:gosec // path is user-configured target metadata
	if err != nil {
		return nil, fmt.Errorf("read target profile %s: %w", resolvedPath, err)
	}

	var profile Profile
	if err := yaml.Unmarshal(data, &profile); err != nil {
		return nil, fmt.Errorf("parse target profile %s: %w", resolvedPath, err)
	}
	profile.Path = resolvedPath
	profile.RootFSPath = resolveOptionalPath(profile.RootFSPath, repoRoot)
	profile.GhidraProject = resolveOptionalPath(profile.GhidraProject, repoRoot)

	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("validate target profile %s: %w", resolvedPath, err)
	}
	return &profile, nil
}

// Validate checks fields required for useful pentest prompt context.
func (p Profile) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("name is required")
	}
	if strings.TrimSpace(p.Scope) == "" {
		return errors.New("scope is required")
	}
	for i, iface := range p.Interfaces {
		if strings.TrimSpace(iface.Name) == "" {
			return fmt.Errorf("interfaces[%d].name is required", i)
		}
		if strings.TrimSpace(iface.Type) == "" {
			return fmt.Errorf("interfaces[%d].type is required", i)
		}
	}
	return nil
}

// RenderInterfaces returns a compact prompt-ready interface inventory.
func (p Profile) RenderInterfaces() string {
	if len(p.Interfaces) == 0 {
		return "(no interfaces declared)"
	}

	lines := make([]string, 0, len(p.Interfaces))
	for _, iface := range p.Interfaces {
		parts := []string{iface.Name + " (" + iface.Type + ")"}
		if iface.Device != "" {
			parts = append(parts, "device="+iface.Device)
		}
		if iface.Baud > 0 {
			parts = append(parts, "baud="+strconv.Itoa(iface.Baud))
		}
		if iface.Host != "" {
			parts = append(parts, "host="+iface.Host)
		}
		if len(iface.Ports) > 0 {
			ports := make([]string, 0, len(iface.Ports))
			for _, port := range iface.Ports {
				ports = append(ports, strconv.Itoa(port))
			}
			parts = append(parts, "ports="+strings.Join(ports, ","))
		}
		if iface.Notes != "" {
			parts = append(parts, "notes="+iface.Notes)
		}
		lines = append(lines, "- "+strings.Join(parts, " "))
	}
	return strings.Join(lines, "\n")
}

func resolveOptionalPath(path, repoRoot string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	return resolvePath(path, repoRoot)
}

func resolvePath(path, repoRoot string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Clean(filepath.Join(repoRoot, path))
}
