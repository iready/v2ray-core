//go:build darwin

package notify

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const notifyTimeout = 3 * time.Second

func show(title, body string) error {
	script := fmt.Sprintf(`display notification %s with title %s`, appleQuote(body), appleQuote(title))
	ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
	defer cancel()

	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		username, _, uid, _, ok := rvstore.LoginUserInfo()
		if !ok || uid <= 0 || strings.TrimSpace(username) == "" {
			return nil
		}
		cmd = exec.CommandContext(ctx, "/bin/launchctl", "asuser", strconv.Itoa(uid),
			"/usr/bin/sudo", "-n", "-u", username, "/usr/bin/osascript", "-e", script)
	} else {
		cmd = exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script)
	}

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func appleQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}
