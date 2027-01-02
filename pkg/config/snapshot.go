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

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

// configFileMu serialises every read-modify-write of the config file and
// of Viper's live state (ApplySection, ReloadFromDisk,
// ReloadFromDiskWithSnapshot, CaptureCurrent, RollbackTo), so a
// concurrent update is never lost. Each exported function holds it over
// its whole transaction and calls an unexported body that does not take it.
var configFileMu sync.Mutex

// ConfigSource describes where the daemon's runtime configuration was
// loaded from. Today we only honor one config file at a time (Viper's
// single-source-of-truth model), but the slice future-proofs the API
// for explicit overlay layering.
type ConfigSource struct {
	Path   string `json:"path"`
	Format string `json:"format"`
}

// ConfigTree is the structured response shape consumed by the platform
// REST API and the WebUI. The Tree is the merged config (defaults +
// overrides + env), as a map; secrets are replaced with the sentinel
// "••••" when RedactSecrets is true. A nested map with a non-string key is
// a map[interface{}]interface{} there; JSONTree gives the JSON form.
type ConfigTree struct {
	Sources       []ConfigSource         `json:"sources"`
	Tree          map[string]interface{} `json:"tree"`
	GeneratedAt   time.Time              `json:"generated_at"`
	RedactedKeys  []string               `json:"redacted_keys,omitempty"`
	SecretsHidden bool                   `json:"secrets_hidden"`
}

// secretRedacted is the value substituted for any redacted leaf in
// the JSON config tree returned to the WebUI / non-privileged callers.
const secretRedacted = "••••"

// secretKeyHints are case-insensitive substrings that, when present in
// a YAML / map key name, mark the corresponding leaf value as secret.
// This is a deliberately conservative heuristic — it errs on the side
// of hiding more than necessary, which is the right tradeoff for
// admin / operator surfaces.
var secretKeyHints = []string{
	"password",
	"passwd",
	"secret",
	"pin",
	"token",
	"apikey",
	"api_key",
	"private",
	"cert_pem",
	"private_key",
	"signing_key",
	"client_secret",
	"shared_key",
	"hmac",
	"hash_key",
	"jwt_secret",
}

// LoadConfigTree resolves the live configuration from Viper, redacts
// secrets if requested, and returns the structured tree plus the
// source files used. Callers obtain this via REST
// (/api/v1/platform/config) or via Service.GetConfigTree for transport
// callers (gRPC / QUIC / MCP / Unix) once protos are extended.
func LoadConfigTree(redactSecrets bool) ConfigTree {
	configFileMu.Lock()
	settings, _ := deepCopyValue(viper.AllSettings()).(map[string]interface{})
	used := viper.ConfigFileUsed()
	format := viperFormat()
	configFileMu.Unlock()

	redactedKeys := []string{}
	if redactSecrets {
		redactInPlace(settings, "", &redactedKeys)
		sort.Strings(redactedKeys)
	}
	sources := []ConfigSource{}
	if used != "" {
		sources = append(sources, ConfigSource{Path: used, Format: format})
	}
	return ConfigTree{
		Sources:       sources,
		Tree:          settings,
		GeneratedAt:   time.Now().UTC(),
		RedactedKeys:  redactedKeys,
		SecretsHidden: redactSecrets,
	}
}

// deepCopyValue copies the maps and slices of a Viper settings value, so
// a caller may change the copy (redactInPlace does) without touching what
// Viper still holds. redactInPlace walks only map[string]interface{},
// map[interface{}]interface{} and []interface{}. A map whose keys are all
// strings becomes the first; one with any other key becomes the second, so
// the integer 7 and the string "7" stay two entries. Every slice or array
// whose elements can hold a map or a slice becomes the third. Other slices
// and arrays keep their type. Nil stays nil and empty stays empty. Leaves are
// returned as they are.
func deepCopyValue(v interface{}) interface{} {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map:
		if rv.IsNil() {
			return map[string]interface{}(nil)
		}
		if !hasOnlyStringKeys(rv) {
			out := make(map[interface{}]interface{}, rv.Len())
			for it := rv.MapRange(); it.Next(); {
				out[it.Key().Interface()] = deepCopyValue(it.Value().Interface())
			}
			return out
		}
		out := make(map[string]interface{}, rv.Len())
		for it := rv.MapRange(); it.Next(); {
			out[fmt.Sprint(it.Key().Interface())] = deepCopyValue(it.Value().Interface())
		}
		return out
	case reflect.Slice:
		switch rv.Type().Elem().Kind() {
		case reflect.Map, reflect.Interface, reflect.Slice, reflect.Array:
			if rv.IsNil() {
				return []interface{}(nil)
			}
			out := make([]interface{}, rv.Len())
			for i := range out {
				out[i] = deepCopyValue(rv.Index(i).Interface())
			}
			return out
		default:
			if rv.IsNil() {
				return v
			}
			out := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
			reflect.Copy(out, rv)
			return out.Interface()
		}
	case reflect.Array:
		switch rv.Type().Elem().Kind() {
		case reflect.Map, reflect.Interface, reflect.Slice, reflect.Array:
			out := make([]interface{}, rv.Len())
			for i := range out {
				out[i] = deepCopyValue(rv.Index(i).Interface())
			}
			return out
		default:
			// An array is copied by value, so v shares nothing.
			return v
		}
	default:
		return v
	}
}

// hasOnlyStringKeys reports whether every key of the map rv is a plain string.
func hasOnlyStringKeys(rv reflect.Value) bool {
	for it := rv.MapRange(); it.Next(); {
		if _, ok := it.Key().Interface().(string); !ok {
			return false
		}
	}
	return true
}

// ErrConfigKeyCollision is returned when two distinct keys of one config map,
// such as the integer 7 and the string "7", would become the same JSON object
// member. Path is the dotted path of that member.
type ErrConfigKeyCollision struct {
	Path string
}

func (e ErrConfigKeyCollision) Error() string {
	return fmt.Sprintf("config: two distinct keys at %q become the same JSON object member", e.Path)
}

// JSONTree returns Tree with every map keyed by strings, the only keys a JSON
// object has. It returns ErrConfigKeyCollision rather than drop a value when
// two keys of a map have the same string form. Tree is not changed.
func (t ConfigTree) JSONTree() (map[string]interface{}, error) {
	out, err := jsonValue(t.Tree, "")
	if err != nil {
		return nil, err
	}
	tree, _ := out.(map[string]interface{})
	return tree, nil
}

// MarshalJSON encodes the tree through JSONTree.
func (t ConfigTree) MarshalJSON() ([]byte, error) {
	tree, err := t.JSONTree()
	if err != nil {
		return nil, err
	}
	type plain ConfigTree // without this method
	p := plain(t)
	p.Tree = tree
	return json.Marshal(p)
}

// jsonValue converts the containers deepCopyValue produces; prefix is the
// dotted path of v.
func jsonValue(v interface{}, prefix string) (interface{}, error) {
	switch t := v.(type) {
	case map[string]interface{}:
		if t == nil {
			return v, nil // v keeps its type
		}
		out := make(map[string]interface{}, len(t))
		for k, child := range t {
			converted, err := jsonValue(child, joinKey(prefix, k))
			if err != nil {
				return nil, err
			}
			out[k] = converted
		}
		return out, nil
	case map[interface{}]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, child := range t {
			name := fmt.Sprint(k)
			path := joinKey(prefix, name)
			if _, taken := out[name]; taken {
				return nil, ErrConfigKeyCollision{Path: path}
			}
			converted, err := jsonValue(child, path)
			if err != nil {
				return nil, err
			}
			out[name] = converted
		}
		return out, nil
	case []interface{}:
		if t == nil {
			return v, nil // v keeps its type
		}
		out := make([]interface{}, len(t))
		for i, child := range t {
			converted, err := jsonValue(child, prefix+"["+strconv.Itoa(i)+"]")
			if err != nil {
				return nil, err
			}
			out[i] = converted
		}
		return out, nil
	default:
		return v, nil
	}
}

// joinKey appends the map key k to the dotted path prefix.
func joinKey(prefix, k string) string {
	if prefix == "" {
		return k
	}
	return prefix + "." + k
}

// ValidateConfigYAML parses the supplied YAML body and returns the
// list of structural / semantic errors found. An empty error slice
// means the document is valid YAML and decodes to a map structure;
// stronger schema checks (referenced files exist, ports are sane,
// etc.) are not performed today — adding those is a follow-up gated
// on first real "I tried to apply this" surface.
func ValidateConfigYAML(yamlBody []byte) []string {
	if len(yamlBody) == 0 {
		return []string{"empty config body"}
	}
	var root map[string]interface{}
	if err := yaml.Unmarshal(yamlBody, &root); err != nil {
		return []string{fmt.Sprintf("yaml unmarshal: %v", err)}
	}
	if len(root) == 0 {
		return []string{"config root is empty"}
	}
	return nil
}

// ReloadFromDisk re-reads the active Viper configuration file and
// optionally re-runs viper.Unmarshal against the supplied target.
// Returns the list of top-level sections present in the reloaded
// settings so callers can broadcast a CONFIG_CHANGED event with
// section granularity.
//
// target may be nil if the caller only wants Viper's internal cache
// refreshed (the WebUI reads viper.AllSettings, not the bound struct).
//
// The decode hooks must mirror app.initConfig — TextUnmarshallerHook
// for custom types like quicbaas.ConsistencyLevel and the
// platform-environment string, the duration hook for time.Duration
// fields, and the slice hook for comma-separated lists. Without
// these the *app.App rejects the reload with cryptic "cannot parse
// value as ..." errors.
func ReloadFromDisk(target interface{}) ([]string, error) {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	return reloadFromDisk(target)
}

// reloadFromDisk is ReloadFromDisk without the lock; the caller holds
// configFileMu.
func reloadFromDisk(target interface{}) ([]string, error) {
	if err := probeConfigFile(target); err != nil {
		return nil, ErrReloadFailed{Cause: err}
	}
	if err := viper.ReadInConfig(); err != nil {
		return nil, ErrReloadFailed{Cause: err}
	}
	if target != nil {
		if err := unmarshalWithHooks(target); err != nil {
			return nil, ErrReloadFailed{Cause: err}
		}
	}
	return sortedTopLevelSections(), nil
}

// probeConfigFile decodes the active config file into a fresh value of
// target's type, so a file that does not decode is refused before Viper's
// live state holds it. There is nothing to probe without a config file or a
// pointer target.
func probeConfigFile(target interface{}) error {
	rt := reflect.TypeOf(target)
	if rt == nil || rt.Kind() != reflect.Ptr || viper.ConfigFileUsed() == "" {
		return nil
	}
	fv := viper.New()
	fv.SetConfigFile(viper.ConfigFileUsed())
	fv.SetConfigType(viperFormat())
	if err := fv.ReadInConfig(); err != nil {
		return err
	}
	return fv.Unmarshal(reflect.New(rt.Elem()).Interface(), DecodeHook())
}

// unmarshalWithHooks runs viper.Unmarshal against target with DecodeHook, the
// same decode app.initConfig uses, so a reloaded configuration decodes exactly
// as the one platformd started with.
func unmarshalWithHooks(target interface{}) error {
	return viper.Unmarshal(target, DecodeHook())
}

// sortedTopLevelSections returns the sorted list of top-level keys
// present in the live viper settings so callers can broadcast a
// CONFIG_CHANGED event with section granularity.
func sortedTopLevelSections() []string {
	settings := viper.AllSettings()
	out := make([]string, 0, len(settings))
	for k := range settings {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ApplySection applies a set of key/value values under a named
// configuration section to the live viper state and, when target is
// non-nil, re-decodes the whole configuration into target so the
// running daemon observes the change immediately.
//
// The update is validated first: the values are applied to a candidate
// copy of the current configuration, which is decoded into a fresh
// value of target's type. A value that does not decode returns
// ErrInvalidSectionValue (wrapped in ErrApplySectionFailed) before the
// live state or the config file changes.
//
// The values are merged into Viper's config layer (MergeConfigMap), not
// set as viper.Set overrides, so ReloadFromDisk and RollbackTo, which
// re-read the file into that layer, undo an unpersisted update, while
// startup overrides and flags keep their values.
//
// When persist is true the active config file is rewritten with its own
// contents plus the section values; startup flags, environment values
// and defaults are not written to it. The file is written first: a
// failed write returns ErrApplySectionFailed with the live state
// untouched. Only then are the values merged into the live state, which
// is not re-read from the file, so every earlier pending (persist=false)
// edit survives a persisted apply, successful or not. When persist is false the change lives in memory until the next
// ReloadFromDisk.
//
// section must be non-empty; each entry in values is applied under the
// dotted key "<section>.<key>". Returns the sorted top-level section
// list after the apply.
func ApplySection(target interface{}, section string, values map[string]string, persist bool) ([]string, error) {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	return applySection(target, section, values, persist)
}

// applySection is ApplySection without the lock; the caller holds
// configFileMu.
func applySection(target interface{}, section string, values map[string]string, persist bool) ([]string, error) {
	if section == "" {
		return nil, ErrApplySectionFailed{Cause: errEmptySection}
	}
	for k := range values {
		if k == "" {
			return nil, ErrApplySectionFailed{Cause: errEmptyKey}
		}
	}
	if persist && viper.ConfigFileUsed() == "" {
		return nil, ErrApplySectionFailed{Cause: errNoConfigFile}
	}

	// Validate a candidate configuration before touching live state.
	if rt := reflect.TypeOf(target); rt != nil && rt.Kind() == reflect.Ptr {
		cand := viper.New()
		if err := cand.MergeConfigMap(viper.AllSettings()); err != nil {
			return nil, ErrApplySectionFailed{Cause: err}
		}
		for k, v := range values {
			cand.Set(section+"."+k, v)
		}
		probe := reflect.New(rt.Elem()).Interface()
		if err := cand.Unmarshal(probe, DecodeHook()); err != nil {
			return nil, ErrApplySectionFailed{Cause: ErrInvalidSectionValue{Section: section, cause: err}}
		}
	}

	// Persist before the live merge, so a failed write leaves the live
	// state, and every pending in-memory edit in it, untouched.
	if persist {
		if err := persistSectionToFile(section, values); err != nil {
			return nil, ErrApplySectionFailed{Cause: err}
		}
	}

	if err := viper.MergeConfigMap(nestSectionValues(section, values)); err != nil {
		return nil, ErrApplySectionFailed{Cause: err}
	}

	if target != nil {
		if err := unmarshalWithHooks(target); err != nil {
			return nil, ErrApplySectionFailed{Cause: err}
		}
	}
	return sortedTopLevelSections(), nil
}

// nestSectionValues turns the dotted keys "<section>.<key>" into the
// nested map shape MergeConfigMap expects.
// persistSectionToFile rewrites the active config file with the file's
// own contents plus the section values. It works on a file-layer Viper,
// not the global one, whose WriteConfig would marshal AllSettings and so
// write every bound flag, default and environment value into the file.
//
// The caller holds configFileMu.
func persistSectionToFile(section string, values map[string]string) error {
	fv := viper.New()
	fv.SetConfigFile(viper.ConfigFileUsed())
	fv.SetConfigType(viperFormat())
	if err := fv.ReadInConfig(); err != nil {
		return err
	}
	if err := fv.MergeConfigMap(nestSectionValues(section, values)); err != nil {
		return err
	}
	return fv.WriteConfig()
}

func nestSectionValues(section string, values map[string]string) map[string]interface{} {
	root := map[string]interface{}{}
	for k, v := range values {
		path := append(strings.Split(section, "."), strings.Split(k, ".")...)
		node := root
		for _, p := range path[:len(path)-1] {
			child, ok := node[p].(map[string]interface{})
			if !ok {
				child = map[string]interface{}{}
				node[p] = child
			}
			node = child
		}
		node[path[len(path)-1]] = v
	}
	return root
}

// ErrApplySectionFailed wraps a failure while applying a config section
// override at runtime.
type ErrApplySectionFailed struct {
	Cause error
}

func (e ErrApplySectionFailed) Error() string {
	return fmt.Sprintf("config: apply section failed: %v", e.Cause)
}

func (e ErrApplySectionFailed) Unwrap() error {
	return e.Cause
}

// ErrInvalidSectionValue is returned (wrapped in ErrApplySectionFailed)
// when a section update does not decode into the configuration. Its
// message names the section only: the decoder's message quotes the
// rejected value, which can be a secret, so it is reachable only
// through Unwrap.
type ErrInvalidSectionValue struct {
	Section string
	cause   error
}

func (e ErrInvalidSectionValue) Error() string {
	return fmt.Sprintf("config: section %q has a value that does not decode into the configuration", e.Section)
}

func (e ErrInvalidSectionValue) Unwrap() error {
	return e.cause
}

var (
	errEmptySection = errors.New("section is required")
	errEmptyKey     = errors.New("config key is required")
	errNoConfigFile = errors.New("no active config file to persist to")
)

// ReloadFromDiskWithSnapshot is ReloadFromDisk wrapped with an
// automatic pre-reload snapshot capture. If store is non-nil and the
// snapshot succeeds, the snapshot ID is returned alongside the
// reloaded section list so the daemon can stamp the audit log with
// the rollback handle. Snapshot failures are non-fatal — the reload
// proceeds even if the snapshot couldn't be persisted, with the
// error returned via the snapErr return value so callers can decide
// whether to surface it.
func ReloadFromDiskWithSnapshot(store SnapshotStore, target interface{}, actor string) (sections []string, snapshotID string, snapErr error, reloadErr error) {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	if store != nil {
		snap, err := captureCurrent(store, "pre-reload", actor)
		if err != nil {
			snapErr = err
		} else {
			snapshotID = snap.ID
		}
	}
	sections, reloadErr = reloadFromDisk(target)
	return
}

// ApplySectionWithSnapshot is ApplySection preceded by a pre-update
// snapshot capture, both under one hold of configFileMu, so two
// concurrent updates can never both snapshot the same old state (a
// rollback of the second would then lose the first). If store is nil no
// snapshot is taken. A snapshot failure is non-fatal: the update still
// runs and the failure is returned in snapErr.
func ApplySectionWithSnapshot(store SnapshotStore, target interface{}, section string, values map[string]string, persist bool, actor string) (sections []string, snapshotID string, snapErr error, applyErr error) {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	if store != nil {
		snap, err := captureCurrent(store, "pre-update", actor)
		if err != nil {
			snapErr = err
		} else {
			snapshotID = snap.ID
		}
	}
	sections, applyErr = applySection(target, section, values, persist)
	return
}

// ErrReloadFailed wraps a failure during runtime reload of the
// platformd configuration from disk. The cause exposes the underlying
// viper / unmarshal error for log analysis.
type ErrReloadFailed struct {
	Cause error
}

func (e ErrReloadFailed) Error() string {
	return fmt.Sprintf("config: reload failed: %v", e.Cause)
}

func (e ErrReloadFailed) Unwrap() error {
	return e.Cause
}

// redactInPlace walks v depth-first and replaces any leaf whose
// parent key matches a secret hint with secretRedacted. Modified
// keys are recorded into out with their full dotted path for the
// response envelope.
func redactInPlace(v interface{}, prefix string, out *[]string) {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, child := range t {
			if redactChild(child, k, joinKey(prefix, k), out) {
				t[k] = secretRedacted
			}
		}
	case map[interface{}]interface{}:
		for k, child := range t {
			name := fmt.Sprint(k)
			if redactChild(child, name, joinKey(prefix, name), out) {
				t[k] = secretRedacted
			}
		}
	case []interface{}:
		for i, child := range t {
			redactInPlace(child, prefix+"["+strconv.Itoa(i)+"]", out)
		}
	}
}

// redactChild handles the map entry child under the key name. It records a
// non-empty secret in out and reports true, so the caller replaces it, and
// walks any other value with redactInPlace.
func redactChild(child interface{}, name, fullKey string, out *[]string) bool {
	if !isSecretKey(name) {
		redactInPlace(child, fullKey, out)
		return false
	}
	if isEmptyLeaf(child) {
		return false
	}
	*out = append(*out, fullKey)
	return true
}

// isSecretKey reports whether the supplied key name matches any of
// the secretKeyHints substrings (case-insensitive).
func isSecretKey(k string) bool {
	lk := strings.ToLower(k)
	for _, hint := range secretKeyHints {
		if strings.Contains(lk, hint) {
			return true
		}
	}
	return false
}

// isEmptyLeaf reports whether the value at a (potentially-secret)
// leaf is effectively empty. We avoid emitting redacted_keys entries
// for keys whose value is empty/nil since there's nothing to hide.
func isEmptyLeaf(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case []interface{}:
		return len(t) == 0
	case map[string]interface{}:
		return len(t) == 0
	}
	return false
}

// viperFormat returns the canonical Viper config-type string for the
// active config file. Defaults to "yaml" when Viper has not been
// initialized.
func viperFormat() string {
	if ext := viper.GetString("config-type"); ext != "" {
		return ext
	}
	if p := viper.ConfigFileUsed(); p != "" {
		switch {
		case strings.HasSuffix(p, ".yaml"), strings.HasSuffix(p, ".yml"):
			return "yaml"
		case strings.HasSuffix(p, ".json"):
			return "json"
		case strings.HasSuffix(p, ".toml"):
			return "toml"
		}
	}
	return "yaml"
}
