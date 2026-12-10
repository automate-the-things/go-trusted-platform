//go:build eventlog_live

package measure

import (
	"crypto"
	"os"
	"sort"
	"testing"
)

// givenEventLogPath is the firmware event log the test is given: the path in
// DISKIMAGE_EVENTLOG (a log copied out of a booted guest). The test fails
// when it is not set: the build tag says the log is there.
func givenEventLogPath(t *testing.T) string {
	t.Helper()
	p := os.Getenv("DISKIMAGE_EVENTLOG")
	if p == "" {
		t.Fatal("DISKIMAGE_EVENTLOG is not set: the eventlog_live tests need a firmware event log")
	}
	return p
}

// TestEventLogReplayAgreesWithCheckEventLog parses the firmware event log it
// is given, replays every bank it carries (PCR 0 seeded from its
// StartupLocality record) and checks CheckEventLog accepts that same replay.
// It checks only that the parser, the replay and CheckEventLog agree on a
// firmware-written log. It uses neither Predict nor a manifest: the check of
// an image's predicted PCRs against a boot is
// TestBootEventLogMatchesTheSignedManifest. make
// integration-test-diskimage-eventlog runs both with -tags eventlog_live; a
// missing or unreadable event log fails them.
func TestEventLogReplayAgreesWithCheckEventLog(t *testing.T) {
	path := givenEventLogPath(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the event log %s: %v", path, err)
	}
	events, err := ParseEventLog(raw)
	if err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	if len(events) == 0 {
		t.Fatalf("%s holds no events after its Spec ID header", path)
	}

	var hashes []crypto.Hash
	for _, e := range events {
		if e.Type == EventNoAction {
			continue
		}
		for h := range e.Digests {
			hashes = append(hashes, h)
		}
		break
	}
	if len(hashes) == 0 {
		t.Fatalf("%s extends no PCR", path)
	}
	sort.Slice(hashes, func(i, j int) bool { return hashes[i] < hashes[j] })

	banks := make([]Bank, 0, len(hashes))
	for _, h := range hashes {
		pcrs, err := ReplayEventLog(events, h)
		if err != nil {
			t.Fatalf("replaying the %v bank: %v", h, err)
		}
		for pcr, v := range pcrs {
			if len(v) != h.Size() {
				t.Fatalf("%v PCR %d replays to %d bytes, want %d", h, pcr, len(v), h.Size())
			}
		}
		banks = append(banks, Bank{Hash: h, PCRs: pcrs})
	}
	if err := CheckEventLog(raw, banks); err != nil {
		t.Fatalf("CheckEventLog against the log's own replay: %v", err)
	}
}
