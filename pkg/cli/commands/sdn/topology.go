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

package sdn

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdnsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/sdn"
)

// topologyPageSize is how many hosts the topology command reads at a time.
const topologyPageSize = 100

// ErrTopologyHostNotFound is a --host that the topology does not hold.
type ErrTopologyHostNotFound struct {
	// Host is the id that was asked for.
	Host string
}

// Error implements the error interface.
func (e *ErrTopologyHostNotFound) Error() string {
	return fmt.Sprintf("host %q is not in the network topology", e.Host)
}

// NewTopologyCommand creates the topology subcommand, which shows the network
// as it is built.
func NewTopologyCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	var host string

	cmd := &cobra.Command{
		Use:   "topology",
		Short: "Show the network as it is built",
		Long: `Show every host with its bridges and ports, and the links between them.

A host is shown with the time its switch was read. One that does not answer
is shown as not_answering, with what it last had. An open link has one known
end; the other end is what the known one says of it.

Examples:
  # The whole network
  platformctl sdn topology

  # One host with its links, by the id the topology shows
  platformctl sdn topology --host 1

  # For a script
  platformctl sdn topology -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTopology(cmd, getFlags(), host)
		},
	}

	cmd.Flags().StringVar(&host, "host", "", "Show this host and its links only, by host id")

	return cmd
}

// runTopology reads the topology and prints it, or the part of one host.
func runTopology(cmd *cobra.Command, flags *cli.CommonFlags, host string) error {
	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	ctx, cancel := newCLIContext()
	defer cancel()

	topo, err := readTopology(ctx, sdnsvc.NewClientFromGRPC(base.Client().SDN()))
	if err != nil {
		return &WrappedError{Msg: "failed to get the network topology", Err: err}
	}
	if host != "" {
		if topo, err = topologyOfHost(topo, host); err != nil {
			return err
		}
	}

	if isStructuredOutput(flags) {
		return base.Output(topo)
	}
	return printTopology(cmd.OutOrStdout(), topo)
}

// readTopology reads every page and returns them as one.
func readTopology(ctx context.Context, client *sdnsvc.Client) (*platformv1.NetworkTopology, error) {
	whole := &platformv1.NetworkTopology{}
	hosts, links := map[string]bool{}, map[string]bool{}
	for page := uint32(1); ; page++ {
		part, err := client.GetNetworkTopology(ctx, &platformv1.PaginationRequest{Page: page, PageSize: topologyPageSize})
		if err != nil {
			return nil, err
		}
		// A host that joins between two reads moves the others along, so one
		// can be on both pages.
		for _, h := range part.GetHosts() {
			if !hosts[h.GetId()] {
				hosts[h.GetId()] = true
				whole.Hosts = append(whole.Hosts, h)
			}
		}
		// A link between hosts of two pages is on both.
		var read []string
		for _, l := range part.GetLinks() {
			key := topologyLinkKey(l)
			if !links[key] {
				read = append(read, key)
				whole.Links = append(whole.Links, l)
			}
		}
		for _, key := range read {
			links[key] = true
		}
		if len(part.GetHosts()) == 0 || page >= part.GetPagination().GetTotalPages() {
			return onePage(whole), nil
		}
	}
}

// onePage gives topo the page that says it is whole.
func onePage(topo *platformv1.NetworkTopology) *platformv1.NetworkTopology {
	topo.Pagination = &platformv1.PaginationResponse{
		Page: 1, PageSize: uint32(len(topo.Hosts)), TotalPages: 1, TotalItems: uint64(len(topo.Hosts)),
	}
	return topo
}

// topologyLinkKey names a link by its kind, its segment and its ends.
func topologyLinkKey(l *platformv1.TopologyLink) string {
	key := fmt.Sprintf("%d %d", l.GetKind(), l.GetSegment())
	for _, e := range []*platformv1.TopologyLinkEnd{l.GetA(), l.GetB()} {
		key += fmt.Sprintf(" %q %q %q %q", e.GetHostId(), e.GetBridge(), e.GetPort(), e.GetAddress())
	}
	return key
}

// topologyOfHost is the host id of topo with the links that end on it.
func topologyOfHost(topo *platformv1.NetworkTopology, id string) (*platformv1.NetworkTopology, error) {
	part := &platformv1.NetworkTopology{}
	for _, h := range topo.GetHosts() {
		if h.GetId() == id {
			part.Hosts = append(part.Hosts, h)
		}
	}
	if len(part.Hosts) == 0 {
		return nil, &ErrTopologyHostNotFound{Host: id}
	}
	for _, l := range topo.GetLinks() {
		if l.GetA().GetHostId() == id || l.GetB().GetHostId() == id {
			part.Links = append(part.Links, l)
		}
	}
	return onePage(part), nil
}

// printTopology renders topo as four tables: the hosts, their bridges, the
// ports of those and the links.
func printTopology(out io.Writer, topo *platformv1.NetworkTopology) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)

	fmt.Fprintln(w, "HOST\tNAME\tSTATE\tREAD AT")
	for _, h := range topo.GetHosts() {
		readAt := "never"
		if h.GetReadAt() != nil {
			readAt = h.GetReadAt().AsTime().Format(time.RFC3339)
		}
		topologyRow(w, h.GetId(), h.GetName(), topologyState(h.GetState().String(), "TOPOLOGY_HOST_STATE_"), readAt)
	}

	fmt.Fprintln(w, "\nHOST\tBRIDGE\tPORTS\tFLOWS")
	for _, h := range topo.GetHosts() {
		for _, b := range h.GetBridges() {
			topologyRow(w, h.GetId(), b.GetName(), topologyCount(b.PortCount), topologyCount(b.FlowCount))
		}
	}

	fmt.Fprintln(w, "\nHOST\tBRIDGE\tPORT\tTYPE\tSTATE\tVLAN\tKIND\tINSTANCE\tTENANT")
	for _, h := range topo.GetHosts() {
		for _, b := range h.GetBridges() {
			for _, p := range b.GetPorts() {
				topologyRow(w, h.GetId(), b.GetName(), p.GetName(), p.GetType(),
					topologyState(p.GetStatus().String(), "PORT_STATUS_"), topologyNumber(p.GetVlan()),
					p.GetInstanceKind(), p.GetInstanceId(), p.GetTenantId())
			}
		}
	}

	fmt.Fprintln(w, "\nLINK\tSEGMENT\tSTATE\tEND A\tEND B")
	for _, l := range topo.GetLinks() {
		topologyRow(w, topologyState(l.GetKind().String(), "TOPOLOGY_LINK_KIND_"), topologyNumber(l.GetSegment()),
			topologyState(l.GetState().String(), "TOPOLOGY_LINK_STATE_"), topologyEnd(l.GetA()), topologyEnd(l.GetB()))
	}
	return w.Flush()
}

// topologyRow writes one row; an empty cell is a dash.
func topologyRow(w io.Writer, cells ...string) {
	for i := range cells {
		cells[i] = cmp.Or(cells[i], "-")
	}
	fmt.Fprintln(w, strings.Join(cells, "\t"))
}

// topologyState is an enum's name as the table shows it.
func topologyState(name, prefix string) string {
	name = strings.ToLower(strings.TrimPrefix(name, prefix))
	if name == "unspecified" {
		return "unknown"
	}
	return name
}

// topologyCount is a count of a bridge, empty when the caller is not given it.
func topologyCount(n *uint32) string {
	if n == nil {
		return ""
	}
	return strconv.FormatUint(uint64(*n), 10)
}

// topologyNumber is a VLAN or a segment, empty when there is none.
func topologyNumber(n uint32) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatUint(uint64(n), 10)
}

// topologyEnd is an end as host/bridge/port with its address; a part that is
// not known is a question mark, and an end of which nothing is known is empty.
func topologyEnd(e *platformv1.TopologyLinkEnd) string {
	var end string
	if e.GetHostId() != "" || e.GetBridge() != "" || e.GetPort() != "" {
		end = cmp.Or(e.GetHostId(), "?") + "/" + cmp.Or(e.GetBridge(), "?") + "/" + cmp.Or(e.GetPort(), "?")
	}
	if e.GetAddress() != "" {
		end = strings.TrimSpace(end + " (" + e.GetAddress() + ")")
	}
	return end
}
