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

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"

	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// Uplink policy routing (#582). Each WAN uplink gets its own routing table
// holding a default route via that ISP's gateway, and ip rules steer (a)
// traffic sourced from the uplink's own addresses and (b) each tunnel's
// outer endpoint pair into that table — the platform's equivalent of the
// ASR's `tunnel route-via … mandatory` plus its return-path PBR. A tunnel
// sourced on uplink A therefore never egresses via uplink B when the main
// table's default moves.
const (
	// MinUplinkTable is the lowest routing table id an uplink may use; the
	// kernel reserves 0, 253-255 and convention leaves 1-99 to operators.
	MinUplinkTable = 100
	// MaxUplinkTable is the highest routing table id an uplink may use.
	MaxUplinkTable = 252
	// DefaultUplinkRulePriority is the ip rule priority for source rules.
	DefaultUplinkRulePriority = 1000
	// tunnelRuleOffset places tunnel endpoint rules ahead of source rules
	// so a tunnel's pin wins over a shared source address.
	tunnelRuleOffset = 100
)

// UplinkConfig describes one WAN uplink.
type UplinkConfig struct {
	// Name is the uplink's identifier, referenced by TunnelConfig.Uplink.
	Name string `yaml:"name" json:"name" mapstructure:"name"`
	// Interface is the Linux interface the uplink lives on.
	Interface string `yaml:"interface" json:"interface" mapstructure:"interface"`
	// Table is the routing table id (100-252), unique per uplink.
	Table int `yaml:"table" json:"table" mapstructure:"table"`
	// GatewayV4 / GatewayV6 are the ISP next hops; at least one is required.
	GatewayV4 string `yaml:"gateway-v4,omitempty" json:"gateway_v4,omitempty" mapstructure:"gateway-v4"`
	GatewayV6 string `yaml:"gateway-v6,omitempty" json:"gateway_v6,omitempty" mapstructure:"gateway-v6"`
	// Addresses are the uplink's own addresses (CIDR); traffic sourced from
	// them is steered into the table.
	Addresses []string `yaml:"addresses" json:"addresses" mapstructure:"addresses"`
	// Priority is the ip rule priority for the source rules (default 1000).
	Priority int `yaml:"priority,omitempty" json:"priority,omitempty" mapstructure:"priority"`
}

// Validate checks the uplink configuration.
func (c *UplinkConfig) Validate() error {
	if c.Name == "" {
		return &ErrInvalidUplinkConfig{Reason: "name is required"}
	}
	if c.Interface == "" {
		return &ErrInvalidUplinkConfig{Name: c.Name, Reason: "interface is required"}
	}
	if c.Table < MinUplinkTable || c.Table > MaxUplinkTable {
		return &ErrInvalidUplinkConfig{Name: c.Name, Reason: "table must be 100-252"}
	}
	if c.GatewayV4 == "" && c.GatewayV6 == "" {
		return &ErrInvalidUplinkConfig{Name: c.Name, Reason: "gateway-v4 or gateway-v6 is required"}
	}
	if c.GatewayV4 != "" {
		gw := net.ParseIP(c.GatewayV4)
		if gw == nil || gw.To4() == nil {
			return &ErrInvalidUplinkConfig{Name: c.Name, Reason: "gateway-v4 is not an IPv4 address"}
		}
	}
	if c.GatewayV6 != "" {
		gw := net.ParseIP(c.GatewayV6)
		if gw == nil || gw.To4() != nil {
			return &ErrInvalidUplinkConfig{Name: c.Name, Reason: "gateway-v6 is not an IPv6 address"}
		}
	}
	if len(c.Addresses) == 0 {
		return &ErrInvalidUplinkConfig{Name: c.Name, Reason: "at least one address is required"}
	}
	for _, a := range c.Addresses {
		if _, _, err := net.ParseCIDR(a); err != nil {
			return &ErrInvalidUplinkConfig{Name: c.Name, Reason: "address " + a + " is not valid CIDR"}
		}
	}
	if c.Priority < 0 {
		return &ErrInvalidUplinkConfig{Name: c.Name, Reason: "priority must not be negative"}
	}
	return nil
}

func (c *UplinkConfig) effectivePriority() int {
	if c.Priority > 0 {
		return c.Priority
	}
	return DefaultUplinkRulePriority
}

type managedUplink struct {
	config UplinkConfig
	// ruleCount is the number of the uplink's source rules.
	ruleCount int
	bindings  map[string]struct{}
}

// UplinkManager owns the per-uplink routing tables and rules. It hands them
// to the owner of the kernel's routes and writes none itself.
type UplinkManager struct {
	uplinks  map[string]*managedUplink
	mu       sync.RWMutex
	logger   *slog.Logger
	nl       netlinkOps
	producer *routeProducer
}

// NewUplinkManager creates an UplinkManager for a process that owns the
// kernel's routes itself: it installs them over the real netlink.
func NewUplinkManager(logger *slog.Logger) *UplinkManager {
	return newUplinkManagerWithOps(logger, &realNetlinkOps{})
}

// NewUplinkManagerWithRoutes creates an UplinkManager that hands every route
// and rule to owner.
func NewUplinkManagerWithRoutes(logger *slog.Logger, owner RouteOwner) *UplinkManager {
	return newUplinkManager(logger, &realNetlinkOps{}, newRouteProducer(logger, owner))
}

func newUplinkManagerWithOps(logger *slog.Logger, nl netlinkOps) *UplinkManager {
	producer := newRouteProducer(logger, newKernelRoutes(nl))
	// The kernel has no sessions and no other writer's leftovers: the set is
	// whole from the start and nothing has to be sent again.
	producer.follow, producer.complete = false, true
	return newUplinkManager(logger, nl, producer)
}

func newUplinkManager(logger *slog.Logger, nl netlinkOps, producer *routeProducer) *UplinkManager {
	return &UplinkManager{uplinks: make(map[string]*managedUplink), logger: logger, nl: nl, producer: producer}
}

// EnsureUplink installs (idempotently) the uplink's table default route(s)
// and source rules. A changed configuration is torn down and re-installed. An
// uplink that could not be installed whole leaves nothing behind.
func (u *UplinkManager) EnsureUplink(ctx context.Context, config UplinkConfig) error {
	if err := config.Validate(); err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	if existing, ok := u.uplinks[config.Name]; ok {
		if uplinkConfigEqual(existing.config, config) {
			return nil
		}
		if err := u.removeUplinkLocked(ctx, existing); err != nil {
			return err
		}
	}
	if _, err := u.nl.LinkByName(config.Interface); err != nil {
		return &ErrUplinkOperationFailed{Name: config.Name, Operation: "resolve interface " + config.Interface, Cause: err}
	}
	rules := config.sourceRules()
	if err := u.producer.Set(ctx, routeHolder{uplink: config.Name}, config.defaultRoutes(), rules); err != nil {
		return &ErrUplinkOperationFailed{Name: config.Name, Operation: "install the default routes and source rules", Cause: err}
	}
	u.uplinks[config.Name] = &managedUplink{config: config, ruleCount: len(rules), bindings: make(map[string]struct{})}
	u.logger.Info("uplink programmed", slog.String("name", config.Name), slog.Int("table", config.Table), slog.String("interface", config.Interface))
	return nil
}

// defaultRoutes returns the default route of each configured gateway.
func (c *UplinkConfig) defaultRoutes() []rib.Route {
	var routes []rib.Route
	for _, gateway := range []string{c.GatewayV4, c.GatewayV6} {
		if gateway == "" {
			continue
		}
		addr := hostPrefix(net.ParseIP(gateway)).Addr()
		unspecified := netip.IPv6Unspecified()
		if addr.Is4() {
			unspecified = netip.IPv4Unspecified()
		}
		routes = append(routes, rib.Route{
			Table: c.Table, Prefix: netip.PrefixFrom(unspecified, 0),
			NextHops: []rib.NextHop{{Gateway: addr, Interface: c.Interface}},
		})
	}
	return routes
}

// sourceRules returns the rule that steers each of the uplink's own addresses
// into its table.
func (c *UplinkConfig) sourceRules() []rib.Rule {
	rules := make([]rib.Rule, 0, len(c.Addresses))
	for _, address := range c.Addresses {
		// Validate has parsed the address.
		ip, _, _ := net.ParseCIDR(address)
		rules = append(rules, rib.Rule{Priority: c.effectivePriority(), Table: c.Table, Src: hostPrefix(ip)})
	}
	return rules
}

// hostPrefix is the prefix that holds ip alone.
func hostPrefix(ip net.IP) netip.Prefix {
	addr, _ := netip.AddrFromSlice(ip)
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen())
}

// BindTunnel pins a tunnel's outer endpoints (local → remote) to the
// uplink's table with a higher-priority rule than the source rules.
func (u *UplinkManager) BindTunnel(ctx context.Context, uplink, tunnel, local, remote string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	mu, ok := u.uplinks[uplink]
	if !ok {
		return &ErrUplinkNotFound{Name: uplink}
	}
	if _, bound := mu.bindings[tunnel]; bound {
		return nil
	}
	localIP, remoteIP := net.ParseIP(local), net.ParseIP(remote)
	if localIP == nil || remoteIP == nil {
		return &ErrInvalidUplinkConfig{Name: uplink, Reason: "tunnel " + tunnel + " endpoints are not IP addresses"}
	}
	rule := rib.Rule{
		Priority: max(mu.config.effectivePriority()-tunnelRuleOffset, 1), Table: mu.config.Table,
		Src: hostPrefix(localIP), Dst: hostPrefix(remoteIP),
	}
	if err := u.producer.Set(ctx, routeHolder{uplink: uplink, tunnel: tunnel}, nil, []rib.Rule{rule}); err != nil {
		return &ErrUplinkOperationFailed{Name: uplink, Operation: "bind tunnel " + tunnel, Cause: err}
	}
	mu.bindings[tunnel] = struct{}{}
	return nil
}

// UnbindTunnel removes a tunnel's endpoint rule from its uplink. It is
// idempotent: an uplink that has already been removed (taking the rule with
// it) or a tunnel that was never bound both return nil.
func (u *UplinkManager) UnbindTunnel(ctx context.Context, uplink, tunnel string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	mu, ok := u.uplinks[uplink]
	if !ok {
		// The uplink is gone, and removeUplinkLocked took every binding's
		// rule with it: the tunnel is already unbound.
		return nil
	}
	if _, bound := mu.bindings[tunnel]; !bound {
		return nil
	}
	if err := u.producer.Drop(ctx, routeHolder{uplink: uplink, tunnel: tunnel}); err != nil {
		return &ErrUplinkOperationFailed{Name: uplink, Operation: "unbind tunnel " + tunnel, Cause: err}
	}
	delete(mu.bindings, tunnel)
	return nil
}

// RemoveUplink tears down the uplink's rules, bindings and table routes.
func (u *UplinkManager) RemoveUplink(ctx context.Context, name string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	mu, ok := u.uplinks[name]
	if !ok {
		return &ErrUplinkNotFound{Name: name}
	}
	return u.removeUplinkLocked(ctx, mu)
}

// removeUplinkLocked withdraws the uplink with its bindings. The uplink is no
// longer managed even when that fails.
func (u *UplinkManager) removeUplinkLocked(ctx context.Context, mu *managedUplink) error {
	holders := []routeHolder{{uplink: mu.config.Name}}
	for tunnel := range mu.bindings {
		holders = append(holders, routeHolder{uplink: mu.config.Name, tunnel: tunnel})
	}
	delete(u.uplinks, mu.config.Name)
	if err := u.producer.Drop(ctx, holders...); err != nil {
		return &ErrUplinkOperationFailed{Name: mu.config.Name, Operation: "remove the routes and rules", Cause: err}
	}
	return nil
}

// EndOfSync says that every uplink and every tunnel binding of the
// configuration is in place. The route owner then removes the routes an
// earlier process left and this one does not have.
func (u *UplinkManager) EndOfSync(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.producer.EndOfSync(ctx)
}

// RoutesErr returns why the kernel does not have every route and rule of the
// uplinks, or nil.
func (u *UplinkManager) RoutesErr() error {
	return u.producer.Err()
}

// List reports every programmed uplink, sorted by name, with the tunnels
// currently pinned to each. It reads the manager's own state and touches
// no netlink socket.
func (u *UplinkManager) List() []UplinkStatus {
	u.mu.RLock()
	defer u.mu.RUnlock()
	out := make([]UplinkStatus, 0, len(u.uplinks))
	for _, mu := range u.uplinks {
		st := UplinkStatus{
			Name:      mu.config.Name,
			Interface: mu.config.Interface,
			Table:     mu.config.Table,
			GatewayV4: mu.config.GatewayV4,
			GatewayV6: mu.config.GatewayV6,
			Addresses: append([]string(nil), mu.config.Addresses...),
			Priority:  mu.config.effectivePriority(),
			RuleCount: mu.ruleCount,
			Tunnels:   make([]string, 0, len(mu.bindings)),
		}
		for tunnel := range mu.bindings {
			st.Tunnels = append(st.Tunnels, tunnel)
		}
		sort.Strings(st.Tunnels)
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Has reports whether name is a managed uplink.
func (u *UplinkManager) Has(name string) bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	_, ok := u.uplinks[name]
	return ok
}

// Close removes every managed uplink. ctx bounds the wait for the route owner.
// What the owner did not confirm by then stays outstanding, and a second Close
// tries it again.
func (u *UplinkManager) Close(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.uplinks = make(map[string]*managedUplink)
	return u.producer.Close(ctx)
}

// kernelRoutes is the route owner of a process without rib: it writes the
// routes and rules to the kernel itself and remembers what it wrote.
type kernelRoutes struct {
	nl     netlinkOps
	routes map[rib.RouteKey]*vnl.Route
	rules  map[rib.Rule]*vnl.Rule
}

func newKernelRoutes(nl netlinkOps) *kernelRoutes {
	return &kernelRoutes{nl: nl, routes: make(map[rib.RouteKey]*vnl.Route), rules: make(map[rib.Rule]*vnl.Rule)}
}

// WaitSession knows one session that never ends.
func (k *kernelRoutes) WaitSession(ctx context.Context, after uint64) (uint64, error) {
	if after == 0 {
		return 1, nil
	}
	<-ctx.Done()
	return 0, ctx.Err()
}

func (k *kernelRoutes) Register(context.Context) error { return nil }

func (k *kernelRoutes) EndOfSync(context.Context) error { return nil }

func (k *kernelRoutes) SyncRoutes(ctx context.Context, table int, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	want := newRouteSet(routes, rules)
	held := newRouteSet(nil, nil)
	for key := range k.routes {
		if _, ok := want.routes[key]; !ok && key.Table == table {
			held.routes[key] = rib.Route{}
		}
	}
	for rule := range k.rules {
		if _, ok := want.rules[rule]; !ok && rule.Table == table {
			held.rules[rule] = struct{}{}
		}
	}
	if err := k.WithdrawRoutes(ctx, held.sortedKeys(), held.sortedRules()); err != nil {
		return nil, err
	}
	return k.AddRoutes(ctx, routes, rules)
}

func (k *kernelRoutes) AddRoutes(_ context.Context, routes []rib.Route, rules []rib.Rule) ([]rib.RouteStatus, error) {
	for _, route := range routes {
		kernel, err := k.kernelRoute(route)
		if err != nil {
			return nil, err
		}
		if err := k.nl.RouteReplace(kernel); err != nil {
			return nil, fmt.Errorf("install route %s: %w", route.Prefix, err)
		}
		k.routes[routeKey(route)] = kernel
	}
	if len(rules) == 0 {
		return nil, nil
	}
	existing, err := k.existingRules()
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	for _, rule := range rules {
		kernel := kernelRule(rule)
		if !ruleInstalled(existing, kernel) {
			if err := k.nl.RuleAdd(kernel); err != nil {
				return nil, fmt.Errorf("install rule from %s: %w", rule.Src, err)
			}
		}
		k.rules[rule] = kernel
	}
	return nil, nil
}

// WithdrawRoutes attempts every removal and returns each failure. What the
// kernel no longer has is forgotten, so its removal is not tried again.
func (k *kernelRoutes) WithdrawRoutes(_ context.Context, keys []rib.RouteKey, rules []rib.Rule) error {
	var errs []error
	for _, rule := range rules {
		kernel, ok := k.rules[rule]
		if !ok {
			continue
		}
		err := k.nl.RuleDel(kernel)
		if err != nil {
			errs = append(errs, fmt.Errorf("remove rule from %s: %w", rule.Src, err))
		}
		if err == nil || kernelHasNone(err) {
			delete(k.rules, rule)
		}
	}
	for _, key := range keys {
		kernel, ok := k.routes[key]
		if !ok {
			continue
		}
		err := k.nl.RouteDel(kernel)
		if err != nil {
			errs = append(errs, fmt.Errorf("remove route %s: %w", key.Prefix, err))
		}
		if err == nil || kernelHasNone(err) {
			delete(k.routes, key)
		}
	}
	return errors.Join(errs...)
}

// kernelHasNone says that a removal failed because there was nothing to
// remove.
func kernelHasNone(err error) bool {
	return errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV)
}

func (k *kernelRoutes) kernelRoute(route rib.Route) (*vnl.Route, error) {
	kernel := &vnl.Route{Table: route.Table, Dst: ipNet(route.Prefix), Scope: vnl.SCOPE_UNIVERSE}
	for _, hop := range route.NextHops {
		link, err := k.nl.LinkByName(hop.Interface)
		if err != nil {
			return nil, fmt.Errorf("resolve interface %s: %w", hop.Interface, err)
		}
		// An uplink's default route has one next hop.
		kernel.LinkIndex, kernel.Gw = link.Attrs().Index, hop.Gateway.AsSlice()
	}
	return kernel, nil
}

func kernelRule(rule rib.Rule) *vnl.Rule {
	kernel := vnl.NewRule()
	kernel.Priority, kernel.Table = rule.Priority, rule.Table
	kernel.Src, kernel.Family = ipNet(rule.Src), family(rule.Src.Addr().AsSlice())
	if rule.Dst.IsValid() {
		kernel.Dst = ipNet(rule.Dst)
	}
	return kernel
}

func ipNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())}
}

func (k *kernelRoutes) existingRules() ([]vnl.Rule, error) {
	v4, err := k.nl.RuleList(vnl.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	v6, err := k.nl.RuleList(vnl.FAMILY_V6)
	if err != nil {
		return nil, err
	}
	return append(v4, v6...), nil
}

func ruleInstalled(existing []vnl.Rule, want *vnl.Rule) bool {
	for i := range existing {
		if rulesEqual(&existing[i], want) {
			return true
		}
	}
	return false
}

func rulesEqual(a, b *vnl.Rule) bool {
	return a.Priority == b.Priority && a.Table == b.Table && a.Family == b.Family &&
		ipnetEqual(a.Src, b.Src) && ipnetEqual(a.Dst, b.Dst)
}

func ipnetEqual(a, b *net.IPNet) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.String() == b.String()
}

func family(ip net.IP) int {
	if ip.To4() != nil {
		return vnl.FAMILY_V4
	}
	return vnl.FAMILY_V6
}

func uplinkConfigEqual(a, b UplinkConfig) bool {
	if a.Name != b.Name || a.Interface != b.Interface || a.Table != b.Table ||
		a.GatewayV4 != b.GatewayV4 || a.GatewayV6 != b.GatewayV6 ||
		a.effectivePriority() != b.effectivePriority() || len(a.Addresses) != len(b.Addresses) {
		return false
	}
	for i := range a.Addresses {
		if a.Addresses[i] != b.Addresses[i] {
			return false
		}
	}
	return true
}
