package mitmctl

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

type harRoot struct {
	Log harLog `json:"log"`
}

type harLog struct {
	Version string     `json:"version"`
	Creator harCreator `json:"creator"`
	Entries []harEntry `json:"entries"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            int64       `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         harTimings  `json:"timings"`
}

type harNV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPostData struct {
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
}

type harRequest struct {
	Method      string       `json:"method"`
	URL         string       `json:"url"`
	HTTPVersion string       `json:"httpVersion"`
	Cookies     []harNV      `json:"cookies"`
	Headers     []harNV      `json:"headers"`
	QueryString []harNV      `json:"queryString"`
	PostData    *harPostData `json:"postData,omitempty"`
	HeadersSize int          `json:"headersSize"`
	BodySize    int          `json:"bodySize"`
}

type harContent struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
}

type harResponse struct {
	Status      int        `json:"status"`
	StatusText  string     `json:"statusText"`
	HTTPVersion string     `json:"httpVersion"`
	Cookies     []harNV    `json:"cookies"`
	Headers     []harNV    `json:"headers"`
	Content     harContent `json:"content"`
	RedirectURL string     `json:"redirectURL"`
	HeadersSize int        `json:"headersSize"`
	BodySize    int        `json:"bodySize"`
}

type harTimings struct {
	Send    int64 `json:"send"`
	Wait    int64 `json:"wait"`
	Receive int64 `json:"receive"`
}

func hdrToHAR(h map[string][]string) []harNV {
	if len(h) == 0 {
		return []harNV{}
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]harNV, 0, len(keys))
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, harNV{Name: k, Value: v})
		}
	}
	return out
}

func queryToHAR(rawURL string) []harNV {
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return []harNV{}
	}
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]harNV, 0, len(keys))
	for _, k := range keys {
		for _, v := range q[k] {
			out = append(out, harNV{Name: k, Value: v})
		}
	}
	return out
}

// BuildHAR 将抓取到的流快照编码为标准 HAR 1.2 JSON。
func BuildHAR(snapshots []FlowSnapshot) ([]byte, error) {
	entries := make([]harEntry, 0, len(snapshots))
	for _, snap := range snapshots {
		reqText, _, _, _ := decodeBodyText(snap.ReqContentType, snap.ReqBody, maxBodyStore)
		respText, _, _, _ := decodeBodyText(snap.RespContentType, snap.RespBody, maxBodyStore)

		var postData *harPostData
		if len(snap.ReqBody) > 0 {
			postData = &harPostData{
				MimeType: snap.ReqContentType,
				Text:     reqText,
			}
		}

		dur := snap.Summary.DurationMs
		if dur < 0 {
			dur = 0
		}
		entries = append(entries, harEntry{
			StartedDateTime: snap.Summary.StartedAt,
			Time:            dur,
			Request: harRequest{
				Method:      snap.Summary.Method,
				URL:         snap.Summary.URL,
				HTTPVersion: "HTTP/1.1",
				Cookies:     []harNV{},
				Headers:     hdrToHAR(snap.ReqHeaders),
				QueryString: queryToHAR(snap.Summary.URL),
				PostData:    postData,
				HeadersSize: -1,
				BodySize:    snap.Summary.ReqSize,
			},
			Response: harResponse{
				Status:      snap.Summary.StatusCode,
				StatusText:  "",
				HTTPVersion: "HTTP/1.1",
				Cookies:     []harNV{},
				Headers:     hdrToHAR(snap.RespHeaders),
				Content: harContent{
					Size:     snap.Summary.RespSize,
					MimeType: strings.Split(snap.RespContentType, ";")[0],
					Text:     respText,
				},
				RedirectURL: headerGet(snap.RespHeaders, "Location"),
				HeadersSize: -1,
				BodySize:    snap.Summary.RespSize,
			},
			Timings: harTimings{Send: 0, Wait: dur, Receive: 0},
		})
	}
	return json.MarshalIndent(harRoot{
		Log: harLog{
			Version: "1.2",
			Creator: harCreator{Name: "rocket-mitm", Version: "1.0"},
			Entries: entries,
		},
	}, "", "  ")
}
