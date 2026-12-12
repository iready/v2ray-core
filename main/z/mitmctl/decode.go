package mitmctl

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

func headerGet(hdr map[string][]string, key string) string {
	if hdr == nil {
		return ""
	}
	if vals := hdr[key]; len(vals) > 0 {
		return vals[0]
	}
	for k, vals := range hdr {
		if strings.EqualFold(k, key) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func splitEncodings(h string) []string {
	h = strings.TrimSpace(h)
	if h == "" || strings.EqualFold(h, "identity") {
		return nil
	}
	parts := strings.Split(h, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || p == "identity" {
			continue
		}
		if i := strings.IndexByte(p, ';'); i >= 0 {
			p = strings.TrimSpace(p[:i])
		}
		if p != "" && p != "identity" {
			out = append(out, p)
		}
	}
	return out
}

func decodeContentEncoding(encHeader string, raw []byte) []byte {
	if len(raw) == 0 {
		return raw
	}
	encodings := splitEncodings(encHeader)
	if len(encodings) == 0 {
		switch {
		case len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b:
			encodings = []string{"gzip"}
		case len(raw) >= 4 && raw[0] == 0x28 && raw[1] == 0xb5 && raw[2] == 0x2f && raw[3] == 0xfd:
			encodings = []string{"zstd"}
		default:
			return raw
		}
	}
	cur := raw
	for i := len(encodings) - 1; i >= 0; i-- {
		next, err := decodeOneEncoding(encodings[i], cur)
		if err != nil || next == nil {
			return cur
		}
		cur = next
	}
	return cur
}

func decodeOneEncoding(enc string, raw []byte) ([]byte, error) {
	limit := int64(maxBodyStore) + 1
	switch enc {
	case "gzip", "x-gzip":
		r, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return io.ReadAll(io.LimitReader(r, limit))
	case "deflate":
		if zr, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
			defer zr.Close()
			if out, err := io.ReadAll(io.LimitReader(zr, limit)); err == nil {
				return out, nil
			}
		}
		r := flate.NewReader(bytes.NewReader(raw))
		defer r.Close()
		return io.ReadAll(io.LimitReader(r, limit))
	case "br":
		return io.ReadAll(io.LimitReader(brotli.NewReader(bytes.NewReader(raw)), limit))
	case "zstd", "x-zstd":
		dec, err := zstd.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer dec.Close()
		return io.ReadAll(io.LimitReader(dec, limit))
	default:
		return raw, nil
	}
}

func parseContentTypeCharset(contentType string) string {
	for _, part := range strings.Split(contentType, ";") {
		part = strings.TrimSpace(part)
		if len(part) < 8 || !strings.EqualFold(part[:7], "charset") {
			continue
		}
		rest := strings.TrimSpace(part[7:])
		if !strings.HasPrefix(rest, "=") {
			continue
		}
		cs := strings.Trim(strings.TrimSpace(rest[1:]), `"'`)
		return strings.ToLower(cs)
	}
	return ""
}

func isBinaryContentType(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	if ct == "" {
		return false
	}
	for _, prefix := range []string{"image/", "audio/", "video/", "font/"} {
		if strings.HasPrefix(ct, prefix) {
			return true
		}
	}
	switch ct {
	case "application/octet-stream", "application/pdf", "application/zip",
		"application/x-gzip", "application/wasm", "application/protobuf",
		"application/x-protobuf", "application/grpc":
		return true
	}
	return false
}

// decodeBodyText 按声明或启发式编码将已解压字节转为可读文本；二进制内容返回 hex 预览。
func decodeBodyText(contentType string, b []byte, maxLen int) (text string, charset string, isBinary bool, truncated bool) {
	if len(b) == 0 {
		return "", "", false, false
	}
	if maxLen > 0 && len(b) > maxLen {
		b = b[:maxLen]
		truncated = true
	}

	declared := parseContentTypeCharset(contentType)
	if isBinaryContentType(contentType) {
		return formatHexPreview(b), "binary", true, truncated
	}

	switch declared {
	case "gbk", "gb2312", "gb18030":
		if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b); err == nil && utf8.Valid(decoded) {
			return string(decoded), "gb18030", false, truncated
		}
	case "big5":
		if decoded, err := traditionalchinese.Big5.NewDecoder().Bytes(b); err == nil && utf8.Valid(decoded) {
			return string(decoded), "big5", false, truncated
		}
	}

	if utf8.Valid(b) {
		return string(b), "utf-8", false, truncated
	}

	// 中文老接口未声明 charset 时尝试 GB18030 启发式解码
	if looksLikeTextBytes(b) {
		if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b); err == nil && isLikelyReadableUTF8(decoded) {
			return string(decoded), "gb18030", false, truncated
		}
	}

	return formatHexPreview(b), "binary", true, truncated
}

func looksLikeTextBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	bad := 0
	for _, c := range b {
		if c == 0 {
			return false
		}
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			bad++
		}
	}
	return float64(bad)/float64(len(b)) < 0.05
}

func isLikelyReadableUTF8(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	total := 0
	bad := 0
	for _, r := range string(b) {
		total++
		if r == utf8.RuneError || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			bad++
		}
	}
	return total > 0 && float64(bad)/float64(total) < 0.05
}

func formatHexPreview(b []byte) string {
	const hexN = 512
	n := len(b)
	if n > hexN {
		n = hexN
	}
	var sb strings.Builder
	sb.WriteString("[binary hex] ")
	for i := 0; i < n; i++ {
		sb.WriteByte("0123456789abcdef"[b[i]>>4])
		sb.WriteByte("0123456789abcdef"[b[i]&0xf])
		if i+1 < n {
			sb.WriteByte(' ')
		}
	}
	return sb.String()
}
