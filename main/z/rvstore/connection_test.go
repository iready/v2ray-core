package rvstore

import "testing"

func TestConnectionModesValidateAndIsComplete(t *testing.T) {
	c := DefaultConnection()
	if c.EffectiveMode() != "remote" {
		t.Fatalf("expected default mode remote, got %q", c.EffectiveMode())
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("default connection should validate: %v", err)
	}
	if c.IsComplete() {
		t.Fatalf("empty token remote connection should not be complete")
	}

	localEmpty := Connection{Mode: "local"}
	if localEmpty.EffectiveMode() != "local" || localEmpty.IsComplete() {
		t.Fatalf("empty local config must be local mode and incomplete: %+v", localEmpty)
	}
	if err := localEmpty.Validate(); err != nil {
		t.Fatalf("empty local config validate failed: %v", err)
	}

	localBad := Connection{Mode: "local", LocalConfig: `{bad json`}
	if err := localBad.Validate(); err == nil {
		t.Fatalf("expected error for invalid local JSON")
	}

	localArray := Connection{Mode: "local", LocalConfig: `[1,2,3]`}
	if err := localArray.Validate(); err == nil {
		t.Fatalf("expected error for non-object local JSON")
	}

	localValid := Connection{
		Mode:        "local",
		LocalConfig: `{"outbounds":[{"tag":"direct","protocol":"freedom"}]}`,
	}
	if err := localValid.Validate(); err != nil {
		t.Fatalf("valid local JSON failed validation: %v", err)
	}
	if !localValid.IsComplete() {
		t.Fatalf("expected valid local connection complete")
	}

	badMode := Connection{Mode: "invalid"}
	if err := badMode.Validate(); err == nil {
		t.Fatalf("expected error for invalid mode")
	}
}
