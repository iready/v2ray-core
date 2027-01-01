//go:build darwin

package regService

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func TestBuildLaunchDaemonPlistInteractive(t *testing.T) {
	plist, err := buildLaunchDaemonPlist(
		"rocket.rocket",
		"/Users/zyq/code/v2ray/build/rocket",
		"/Users/zyq/code/v2ray/build",
		"rocket",
		"/Users/zyq/.rv",
		"zyq",
		501,
		20,
	)
	if err != nil {
		t.Fatalf("buildLaunchDaemonPlist returned error: %v", err)
	}

	dec := xml.NewDecoder(strings.NewReader(plist))
	for {
		_, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("generated plist is not valid XML: %v\n%s", err, plist)
		}
	}

	for _, want := range []string{
		"<string>rocket.rocket</string>",
		"<string>/Users/zyq/code/v2ray/build/rocket</string>",
		"<string>/Users/zyq/code/v2ray/build</string>",
		"<key>ProcessType</key>\n    <string>Interactive</string>",
		"<key>SuccessfulExit</key>\n        <false/>",
		"<key>ThrottleInterval</key>\n    <integer>3</integer>",
		"<key>ROCKET_DATA_DIR</key>\n        <string>/Users/zyq/.rv</string>",
		"<key>ROCKET_USER</key>\n        <string>zyq</string>",
		"<key>ROCKET_UID</key>\n        <string>501</string>",
		"<key>ROCKET_GID</key>\n        <string>20</string>",
		"<string>/tmp/rocket.err</string>",
		"<string>/tmp/rocket.out</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("plist missing %q:\n%s", want, plist)
		}
	}

	if strings.Contains(plist, "<string>Background</string>") {
		t.Fatalf("plist must not use Background ProcessType:\n%s", plist)
	}
}

func TestBuildMenubarAgentPlist(t *testing.T) {
	plist, err := buildMenubarAgentPlist("/Users/zyq/code/v2ray/build/rocket", "/Users/zyq/code/v2ray/build")
	if err != nil {
		t.Fatalf("buildMenubarAgentPlist returned error: %v", err)
	}

	dec := xml.NewDecoder(strings.NewReader(plist))
	for {
		_, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("generated menubar plist is not valid XML: %v\n%s", err, plist)
		}
	}

	for _, want := range []string{
		"<string>rocket.menubar</string>",
		"<string>/Users/zyq/code/v2ray/build/rocket</string>",
		"<string>-menubar</string>",
		"<key>LimitLoadToSessionType</key>\n    <string>Aqua</string>",
		"<key>SuccessfulExit</key>\n        <false/>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("menubar plist missing %q:\n%s", want, plist)
		}
	}
}

func TestBuildLaunchDaemonPlistXMLEscape(t *testing.T) {
	plist, err := buildLaunchDaemonPlist(
		"rocket.a&b",
		"/tmp/a&b/<rocket>",
		"/tmp/a&b",
		"r&d<1>",
		"/tmp/a&b/.rv",
		"u&1",
		501,
		20,
	)
	if err != nil {
		t.Fatalf("buildLaunchDaemonPlist returned error: %v", err)
	}

	dec := xml.NewDecoder(strings.NewReader(plist))
	for {
		_, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("escaped plist is not valid XML: %v\n%s", err, plist)
		}
	}

	if !strings.Contains(plist, "a&amp;b/&lt;rocket&gt;") {
		t.Fatalf("plist did not escape special XML chars:\n%s", plist)
	}
}
