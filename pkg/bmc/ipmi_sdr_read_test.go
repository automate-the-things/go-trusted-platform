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

package bmc

import (
	"context"
	"errors"
	"testing"
)

// limitSDRReads makes the fake controller refuse a read of more than limit
// bytes of a record with code, and answer smaller reads by offset and length.
func limitSDRReads(s *fakeIPMISession, limit int, code uint8) {
	key := ipmiKey(netFnStorage, cmdGetSDR)
	whole := s.handlers[key]
	s.handlers[key] = func(data []byte) ([]byte, error) {
		offset, count := int(data[4]), int(data[5])
		if count > limit {
			return nil, ErrCompletionCode{Code: code, Command: cmdGetSDR, NetFn: netFnStorage}
		}
		resp, err := whole(data)
		if err != nil {
			return nil, err
		}
		record := resp[2:]
		offset = min(offset, len(record))
		end := min(offset+count, len(record))
		return append(append([]byte{}, resp[:2]...), record[offset:end]...), nil
	}
}

func sdrReadSession() *fakeIPMISession {
	return sdrSession(map[uint16]sdrEntry{
		0x0000: {next: 0x0002, record: fullSDR(0x0001, 0x10, 1, 1, "CPU Temp")},
		0x0002: {next: 0xFFFF, record: fullSDR(0x0002, 0x11, 1, 1, "PCH Temp")},
	}, map[byte][]byte{0x10: {42, 0xC0, 0x00}, 0x11: {51, 0xC0, 0x00}})
}

// A controller that cannot send a whole record answers with completion code
// 0xCA; its records are read in parts and none is missing.
func TestIPMIClient_GetSensors_ReadsRecordsInParts(t *testing.T) {
	for _, limit := range []int{16, 7, 3} {
		s := sdrReadSession()
		limitSDRReads(s, limit, 0xCA)
		got, err := oemTestClient(s).GetSensors(context.Background())
		if err != nil {
			t.Fatalf("limit %d: GetSensors: %v", limit, err)
		}
		if len(got) != 2 || got[0].Name != "CPU Temp" || got[0].Value != 42 ||
			got[1].Name != "PCH Temp" || got[1].Value != 51 {
			t.Errorf("limit %d: GetSensors = %+v, want both sensors", limit, got)
		}
	}
}

// Any other failure is returned: the records read before it are not the
// whole repository.
func TestIPMIClient_GetSensors_RecordReadErrorIsReturned(t *testing.T) {
	timeout := errors.New("rmcp timeout")
	tests := []struct {
		name  string
		setup func(*fakeIPMISession)
		want  error
	}{
		{"transport failure on the second record", func(s *fakeIPMISession) {
			key := ipmiKey(netFnStorage, cmdGetSDR)
			whole := s.handlers[key]
			s.handlers[key] = func(data []byte) ([]byte, error) {
				if data[2] != 0 {
					return nil, timeout
				}
				return whole(data)
			}
		}, timeout},
		{"another completion code", func(s *fakeIPMISession) {
			limitSDRReads(s, 16, 0xC5)
		}, ErrCompletionCode{Code: 0xC5, Command: cmdGetSDR, NetFn: netFnStorage}},
		{"every length refused", func(s *fakeIPMISession) {
			limitSDRReads(s, 0, 0xCA)
		}, ErrCompletionCode{Code: 0xCA, Command: cmdGetSDR, NetFn: netFnStorage}},
		{"failure in a later part", func(s *fakeIPMISession) {
			limitSDRReads(s, 16, 0xCA)
			key := ipmiKey(netFnStorage, cmdGetSDR)
			parts := s.handlers[key]
			s.handlers[key] = func(data []byte) ([]byte, error) {
				if data[4] > 5 {
					return nil, timeout
				}
				return parts(data)
			}
		}, timeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := sdrReadSession()
			tt.setup(s)
			got, err := oemTestClient(s).GetSensors(context.Background())
			var read ErrSensorRead
			if !errors.As(err, &read) || !errors.Is(err, tt.want) {
				t.Fatalf("GetSensors = %+v, %v; want ErrSensorRead with %v", got, err, tt.want)
			}
		})
	}
}

// A part without data makes no progress and must not be asked for again.
func TestIPMIClient_GetSensors_EmptyRecordPartIsAnError(t *testing.T) {
	s := sdrReadSession()
	limitSDRReads(s, 16, 0xCA)
	key := ipmiKey(netFnStorage, cmdGetSDR)
	parts := s.handlers[key]
	s.handlers[key] = func(data []byte) ([]byte, error) {
		resp, err := parts(data)
		if err == nil && data[4] > 0 {
			resp = resp[:2]
		}
		return resp, err
	}
	_, err := oemTestClient(s).GetSensors(context.Background())
	var short ErrSDRResponseTooShort
	if !errors.As(err, &short) {
		t.Fatalf("GetSensors error = %v, want ErrSDRResponseTooShort", err)
	}
}
