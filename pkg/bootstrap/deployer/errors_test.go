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

package deployer

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestErrorMessagesAndCauses(t *testing.T) {
	cause := errFake{what: "cause"}
	tests := []struct {
		err   error
		parts []string
		wraps bool
	}{
		{ErrSSHConnect{Host: "h", Port: 2222, Cause: cause}, []string{"h:2222", "fake: cause"}, true},
		{ErrSSHCommand{Command: "ls", Output: "boom", Cause: cause}, []string{`"ls"`, "boom"}, true},
		{ErrSSHKeyRead{Path: "/k", Cause: cause}, []string{"read SSH key /k"}, true},
		{ErrSSHKeyParse{Path: "/k", Cause: cause}, []string{"parse SSH key /k"}, true},
		{ErrFileCopy{Local: "/l", Remote: "/r", Cause: cause}, []string{"copy /l to /r"}, true},
		{ErrFileRead{Path: "/p", Cause: cause}, []string{"local file /p"}, true},
		{ErrNetbootMediaStage{Step: "uploading x", Err: cause}, []string{"netboot media: uploading x: fake: cause"}, true},
		{ErrRemoteFileNotFound{Path: "/p"}, []string{"not found: /p"}, false},
		{ErrUnexpectedStatOutput{Output: "1 2 3"}, []string{`"1 2 3"`}, false},
		{ErrContainerNotRunning{ContainerID: "c", Host: "h"}, []string{"container c on h is not running"}, false},
		{ErrContainerStateMismatch{ContainerID: "c", Host: "h", Field: "image", Want: "a", Got: "b"}, []string{"image", `want="a"`, `got="b"`}, false},
		{ErrInvalidDeployConfig{Field: "host", Reason: "must not be empty"}, []string{"field host: must not be empty"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.parts[0], func(t *testing.T) {
			msg := tt.err.Error()
			assert.True(t, strings.HasPrefix(msg, "deployer: "), msg)
			for _, p := range tt.parts {
				assert.Contains(t, msg, p)
			}
			assert.Equal(t, tt.wraps, errors.Is(tt.err, cause))
		})
	}
}
