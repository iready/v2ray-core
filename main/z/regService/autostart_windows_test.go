//go:build windows

package regService

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestBuildAutoStartTaskXML(t *testing.T) {
	exe := `C:\Tools\R&D\rocket.exe`
	raw, err := buildAutoStartTaskXML(exe)
	if err != nil {
		t.Fatalf("buildAutoStartTaskXML: %v", err)
	}
	var parsed any
	if err := xml.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("invalid xml: %v\n%s", err, raw)
	}
	for _, want := range []string{
		`<Command>C:\Tools\R&amp;D\rocket.exe</Command>`,
		`<RunLevel>HighestAvailable</RunLevel>`,
		`<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`,
		`<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`,
		`<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`,
		`<Priority>4</Priority>`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("task XML missing %q:\n%s", want, raw)
		}
	}
}
