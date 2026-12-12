package mitmctl

import (
	"fmt"
	"sort"
	"strings"
)

var skipCurlHeaders = map[string]bool{
	"content-length":    true,
	"host":              true,
	"connection":        true,
	"proxy-connection":  true,
	"transfer-encoding": true,
	"accept-encoding":   true,
	"x-rocket-map-from": true,
	"x-rocket-replay":   true,
}

func quoteBashSingle(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func quotePowerShellSingle(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// BuildCurl 按指定 shell 风格（bash / powershell）构造可复现请求的 cURL 命令。
func BuildCurl(detail FlowDetail, rawReqBody []byte, shell string) string {
	ps := strings.EqualFold(strings.TrimSpace(shell), "powershell") || strings.EqualFold(strings.TrimSpace(shell), "ps")
	quote := quoteBashSingle
	cmd := "curl"
	cont := " \\\n  "
	if ps {
		quote = quotePowerShellSingle
		cmd = "curl.exe"
		cont = " `\n  "
	}

	var parts []string
	method := strings.ToUpper(strings.TrimSpace(detail.Method))
	if method == "" {
		method = "GET"
	}
	parts = append(parts, cmd+" -X "+method+" "+quote(detail.URL))

	hasCompression := detail.RespEncoding != "" && !strings.EqualFold(detail.RespEncoding, "identity")
	if headerGet(detail.ReqHeaders, "Accept-Encoding") != "" {
		hasCompression = true
	}
	if hasCompression {
		parts = append(parts, "--compressed")
	}

	keys := make([]string, 0, len(detail.ReqHeaders))
	for k := range detail.ReqHeaders {
		if skipCurlHeaders[strings.ToLower(k)] {
			continue
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return strings.ToLower(keys[i]) < strings.ToLower(keys[j])
	})
	for _, k := range keys {
		for _, v := range detail.ReqHeaders[k] {
			parts = append(parts, "-H "+quote(fmt.Sprintf("%s: %s", k, v)))
		}
	}

	if len(rawReqBody) > 0 {
		if detail.ReqBinary {
			parts = append(parts, "--data-binary "+quote("@body.bin"))
		} else {
			parts = append(parts, "--data-raw "+quote(string(rawReqBody)))
		}
	}
	return strings.Join(parts, cont)
}
