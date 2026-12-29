// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build kubernetes

package kube

import (
	"github.com/spf13/cobra"
)

// Built reports whether the group was compiled in (the `kubernetes` tag).
const Built = true

// Engine consumes the objects a verb read. The assess and import engines are
// their own SPEC rows (kubernetes-assess, kubernetes-import): assess is the
// classifier of assess.go; until a row ships, its engine stops with a
// NotShippedError naming it.
type Engine func(cmd *cobra.Command, objs []Object) error

var (
	assessEngine Engine = assess
	importEngine Engine = notShipped("import", "kubernetes-import")
)

func notShipped(verb, row string) Engine {
	return func(*cobra.Command, []Object) error {
		return &NotShippedError{Verb: verb, Row: row}
	}
}

// inputFlags are the flags of a verb that reads objects.
type inputFlags struct {
	cluster ClusterSource
	reader  string
}

func (f *inputFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.cluster.Kubeconfig, "kubeconfig", "",
		"read a live cluster through this read-only kubeconfig (runs the "+ReaderName+" plugin)")
	cmd.Flags().StringVar(&f.cluster.Context, "kube-context", "", "kubeconfig context (default: its current context)")
	cmd.Flags().StringVar(&f.cluster.Namespace, "namespace", "", "read one namespace of the live cluster (default: all)")
	cmd.Flags().StringVar(&f.reader, "reader", "",
		"path of the "+ReaderName+" plugin (default: $"+ReaderEnv+", next to platformctl, then PATH)")
}

// read returns every object named by the paths, then those of the live
// cluster when a kubeconfig is given.
func (f *inputFlags) read(cmd *cobra.Command, paths []string) ([]Object, error) {
	if len(paths) == 0 && f.cluster.Kubeconfig == "" {
		return nil, ErrNoInput
	}
	objs, err := ReadPaths(paths, cmd.InOrStdin())
	if err != nil {
		return nil, err
	}
	if f.cluster.Kubeconfig == "" {
		return objs, nil
	}
	path, err := FindReader(f.reader)
	if err != nil {
		return nil, err
	}
	live, err := ReadCluster(cmd.Context(), path, f.cluster)
	if err != nil {
		return nil, err
	}
	return append(objs, live...), nil
}

// NewCommand returns the `platformctl kube` group: assess, import and cluster.
func NewCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "kube",
		Short: "Kubernetes assess, import and cluster",
		Long: "Assess and import Kubernetes manifests, rendered charts or a live cluster, and " +
			"manage a tenant's Kubernetes cluster. Manifests are read as plain documents; a live " +
			"cluster is read by the " + ReaderName + " plugin, so platformctl links no Kubernetes module.",
	}
	assessCmd := newReadVerb("assess", "Classify every object of manifests, a rendered chart or a live cluster", &assessEngine)
	registerAssessFlags(assessCmd)
	cmd.AddCommand(assessCmd)
	cmd.AddCommand(newReadVerb("import", "Turn Kubernetes objects into native descriptors", &importEngine))
	cmd.AddCommand(newClusterCommand())
	return cmd
}

func newReadVerb(verb, short string, engine *Engine) *cobra.Command {
	var in inputFlags
	cmd := &cobra.Command{
		Use:          verb + " [manifest|dir|-]... [--kubeconfig <path>]",
		Short:        short,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			objs, err := in.read(cmd, args)
			if err != nil {
				return err
			}
			return (*engine)(cmd, objs)
		},
	}
	in.register(cmd)
	return cmd
}

func newClusterCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Create, scale and delete a tenant's Kubernetes cluster",
	}
	for _, v := range []struct{ verb, short string }{
		{"create", "Create a cluster on the tenant's control nodes and return an admin kubeconfig"},
		{"scale", "Change a cluster's nodes"},
		{"delete", "Remove a cluster"},
	} {
		verb := v.verb
		cmd.AddCommand(&cobra.Command{
			Use:          verb + " <name>",
			Short:        v.short,
			Args:         cobra.ExactArgs(1),
			SilenceUsage: true,
			RunE: func(*cobra.Command, []string) error {
				return &NotShippedError{Verb: "cluster " + verb, Row: "kubernetes-cluster"}
			},
		})
	}
	return cmd
}
