package sirillm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxStoredImages   = 12
	maxImageBytes     = 12 * 1024 * 1024
	maxEditImages     = 4
	defaultImgWidth   = 1024
	defaultImgHeight  = 1024
)

// ImageTool 让模型自主决定是否画图/改图的客户端工具。
var ImageTool = ToolDef{
	Name:        "generate_image",
	Description: "根据用户的要求生成新图片，或基于对话里用户发来的照片或之前生成的图片进行修改、重绘、换背景、转风格。只在用户明确要求画图、生成图片、修图、改图、换一张图（包括换头像、壁纸）时调用。",
	Parameters: map[string]any{
		"type": "object",
		"properties": map[string]any{
			"prompt": map[string]any{
				"type":        "string",
				"description": "给绘图模型的详细描述，用英文写：主体、风格、构图、光线、色调；如果是修改原图，明确写出要保留和修改的部分。",
			},
			"caption": map[string]any{
				"type":        "string",
				"description": "用用户的语言写一两句话，向用户说明画了或改了什么。",
			},
			"use_input_images": map[string]any{
				"type":        "boolean",
				"description": "是否基于对话里最近的照片或之前生成的图片修改或参考。改图、修图、换背景、换风格、调整刚画的图时设为 true；画全新无关的图时设为 false。",
			},
		},
		"required": []string{"prompt", "caption"},
	},
}

// SearchTool 服务端联网工具与画图工具互斥时的轻量路由工具。
var SearchTool = ToolDef{
	Name:        "search_web",
	Description: "上网搜索最新或实时信息。当用户询问新闻、天气、日期事件、价格、汇率、赛事、近期动态，或任何超出你知识范围、需要联网核实的实时事实时调用，不要靠猜测回答。",
	Parameters: map[string]any{
		"type": "object",
		"properties": map[string]any{
			"query": map[string]any{"type": "string", "description": "用于联网搜索的关键词"},
		},
		"required": []string{"query"},
	},
}

// StoredImage 存在内存中的生成图片。
type StoredImage struct {
	ID        string
	Mime      string
	Ext       string
	Data      []byte
	Width     int
	Height    int
	CreatedAt time.Time
}

// ImageStore 线程安全的本地图片缓存。
type ImageStore struct {
	mu    sync.RWMutex
	order []string
	items map[string]*StoredImage
}

func NewImageStore() *ImageStore {
	return &ImageStore{items: make(map[string]*StoredImage)}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// DescribeImage 探测图片的 MIME、扩展名和宽高。
func DescribeImage(data []byte) (mime, ext string, w, h int) {
	mime, ext = "image/png", "png"
	if len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
		mime, ext = "image/jpeg", "jpg"
	} else if len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP" {
		mime, ext = "image/webp", "webp"
	} else if len(data) >= 8 && string(data[:4]) == "\x89PNG" {
		mime, ext = "image/png", "png"
	}
	if mime == "image/webp" {
		if ww, hh := parseWebPDimensions(data); ww > 0 && hh > 0 {
			return mime, ext, ww, hh
		}
	}
	if cfg, _, err := image.DecodeConfig(bytes.NewReader(data)); err == nil && cfg.Width > 0 && cfg.Height > 0 {
		return mime, ext, cfg.Width, cfg.Height
	}
	return mime, ext, defaultImgWidth, defaultImgHeight
}

func parseWebPDimensions(data []byte) (int, int) {
	if len(data) < 30 || string(data[0:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return 0, 0
	}
	switch string(data[12:16]) {
	case "VP8 ":
		if len(data) >= 30 && data[23] == 0x9d && data[24] == 0x01 && data[25] == 0x2a {
			w := int(binary.LittleEndian.Uint16(data[26:28]) & 0x3fff)
			h := int(binary.LittleEndian.Uint16(data[28:30]) & 0x3fff)
			return w, h
		}
	case "VP8L":
		if len(data) >= 25 && data[20] == 0x2f {
			bits := binary.LittleEndian.Uint32(data[21:25])
			w := int(bits&0x3fff) + 1
			h := int((bits>>14)&0x3fff) + 1
			return w, h
		}
	case "VP8X":
		if len(data) >= 30 {
			w := int(uint32(data[24])|uint32(data[25])<<8|uint32(data[26])<<16) + 1
			h := int(uint32(data[27])|uint32(data[28])<<8|uint32(data[29])<<16) + 1
			return w, h
		}
	}
	return 0, 0
}

// Save 保存生成的图片并返回对外暴露的 URL 及元数据。
func (s *ImageStore) Save(data []byte) (*StoredImage, string) {
	mime, ext, w, h := DescribeImage(data)
	id := randomHex(8)
	img := &StoredImage{
		ID:        id,
		Mime:      mime,
		Ext:       ext,
		Data:      data,
		Width:     w,
		Height:    h,
		CreatedAt: time.Now(),
	}
	s.mu.Lock()
	if s.items == nil {
		s.items = make(map[string]*StoredImage)
	}
	s.items[id] = img
	s.order = append(s.order, id)
	for len(s.order) > maxStoredImages {
		evict := s.order[0]
		s.order = s.order[1:]
		delete(s.items, evict)
	}
	s.mu.Unlock()
	publicURL := fmt.Sprintf("https://%s%s%s.%s", ImageHost, ImagePathPrefix, id, ext)
	return img, publicURL
}

// Get 按 ID 取回图片。
func (s *ImageStore) Get(id string) (*StoredImage, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	img, ok := s.items[id]
	return img, ok
}

// RefImage 改图时使用的参考图片。
type RefImage struct {
	Mime string
	Data string // base64
}

// SourceImages 从最近一条带图片或 image_ref 的消息中收集最多 4 张参考图。
func SourceImages(messages []Message, store *ImageStore) []RefImage {
	for i := len(messages) - 1; i >= 0; i-- {
		var resolved []RefImage
		for _, p := range messages[i].Parts {
			if len(resolved) >= maxEditImages {
				break
			}
			switch p.Type {
			case "image":
				resolved = append(resolved, RefImage{Mime: p.Mime, Data: p.Data})
			case "image_ref":
				if store != nil {
					if stored, ok := store.Get(p.ID); ok && len(stored.Data) > 0 {
						resolved = append(resolved, RefImage{
							Mime: stored.Mime,
							Data: base64.StdEncoding.EncodeToString(stored.Data),
						})
					}
				}
			}
		}
		if len(resolved) > 0 {
			return resolved
		}
	}
	return nil
}

func usesOpenAIEdit(ic ImageConfig) bool {
	return IsOpenAIURL(ic.BaseURL) || (ic.OpenAIEdit && !IsXAIURL(ic.BaseURL))
}

func CanEditImages(ic ImageConfig) bool {
	return IsGeminiURL(ic.BaseURL) || usesOpenAIEdit(ic) || IsXAIURL(ic.BaseURL)
}

// GenerateImage 调用绘图/改图接口并返回原始图片字节。
func GenerateImage(ctx context.Context, ic ImageConfig, proxyURL, prompt string, refs []RefImage, timeoutSec int) ([]byte, error) {
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	headers.Set("Accept", "application/json")
	headers.Set("User-Agent", UserAgent)
	for k, v := range ic.Headers {
		headers.Set(k, v)
	}

	var targetURL string
	var bodyMap map[string]any

	if IsGeminiURL(ic.BaseURL) {
		if ic.Key != "" {
			headers.Set("x-goog-api-key", ic.Key)
		}
		parts := make([]any, 0, len(refs)+1)
		for _, r := range refs {
			parts = append(parts, map[string]any{"inlineData": map[string]any{"mimeType": r.Mime, "data": r.Data}})
		}
		parts = append(parts, map[string]any{"text": prompt})
		gc := map[string]any{"responseModalities": []string{"IMAGE"}}
		for k, v := range ic.Extra {
			gc[k] = v
		}
		targetURL = fmt.Sprintf("%s/models/%s:generateContent", GeminiRoot, url.PathEscape(strings.TrimPrefix(ic.Model, "models/")))
		bodyMap = map[string]any{
			"contents":         []any{map[string]any{"role": "user", "parts": parts}},
			"generationConfig": gc,
		}
	} else {
		if ic.Key != "" {
			headers.Set("Authorization", "Bearer "+ic.Key)
		}
		root := apiRoot(ic.BaseURL)
		if len(refs) > 0 {
			if usesOpenAIEdit(ic) {
				imgs := make([]any, 0, len(refs))
				for _, r := range refs {
					imgs = append(imgs, map[string]any{"image_url": fmt.Sprintf("data:%s;base64,%s", r.Mime, r.Data)})
				}
				targetURL = joinEndpoint(root, "/images/edits")
				bodyMap = map[string]any{"model": ic.Model, "prompt": prompt, "images": imgs}
			} else if IsXAIURL(ic.BaseURL) {
				targetURL = joinEndpoint(root, "/images/edits")
				bodyMap = map[string]any{"model": ic.Model, "prompt": prompt}
				if len(refs) == 1 {
					bodyMap["image"] = map[string]any{"url": fmt.Sprintf("data:%s;base64,%s", refs[0].Mime, refs[0].Data), "type": "image_url"}
				} else {
					imgs := make([]any, 0, len(refs))
					for _, r := range refs {
						imgs = append(imgs, map[string]any{"url": fmt.Sprintf("data:%s;base64,%s", r.Mime, r.Data), "type": "image_url"})
					}
					bodyMap["images"] = imgs
				}
			} else {
				return nil, &UpstreamError{Message: "当前绘图服务商不支持改图（兼容 OpenAI JSON 改图的中转可开启「中转改图」）。"}
			}
		} else {
			targetURL = joinEndpoint(root, "/images/generations")
			bodyMap = map[string]any{"model": ic.Model, "prompt": prompt}
		}
		for k, v := range ic.Extra {
			bodyMap[k] = v
		}
	}

	reqBody, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, &UpstreamError{Message: "构造绘图请求失败：" + err.Error()}
	}
	status, _, raw, err := doRequestWithRetry(ctx, proxyURL, http.MethodPost, targetURL, headers, reqBody, timeoutSec)
	if err != nil {
		return nil, &UpstreamError{Message: "连不上画图服务：" + err.Error()}
	}
	if status < 200 || status >= 300 {
		return nil, &UpstreamError{Message: fmt.Sprintf("上游返回 %d：%s", status, extractErrorMessage(raw)), Status: status}
	}

	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, &UpstreamError{Message: "画图接口返回的不是 JSON：" + extractErrorMessage(raw)}
	}
	if obj["error"] != nil {
		return nil, &UpstreamError{Message: "上游报错：" + extractErrorMessage(raw)}
	}

	// Gemini 原生图片
	if cands, ok := obj["candidates"].([]any); ok && len(cands) > 0 {
		if c0, ok := cands[0].(map[string]any); ok {
			if content, ok := c0["content"].(map[string]any); ok {
				if parts, ok := content["parts"].([]any); ok {
					for _, rp := range parts {
						pm, ok := rp.(map[string]any)
						if !ok {
							continue
						}
						if thought, _ := pm["thought"].(bool); thought {
							continue
						}
						blob, _ := pm["inlineData"].(map[string]any)
						if blob == nil {
							blob, _ = pm["inline_data"].(map[string]any)
						}
						if blob != nil {
							if b64, ok := blob["data"].(string); ok && b64 != "" {
								decoded, derr := base64.StdEncoding.DecodeString(b64)
								if derr != nil {
									return nil, &UpstreamError{Message: "解码生成的图片失败"}
								}
								return decoded, nil
							}
						}
					}
				}
			}
		}
		return nil, &UpstreamError{Message: "上游没有返回图片。"}
	}

	// OpenAI / Grok / Relay
	var item map[string]any
	if list, ok := obj["data"].([]any); ok && len(list) > 0 {
		item, _ = list[0].(map[string]any)
	} else if list, ok := obj["images"].([]any); ok && len(list) > 0 {
		item, _ = list[0].(map[string]any)
	}
	if item != nil {
		b64, _ := item["b64_json"].(string)
		if b64 == "" {
			b64, _ = item["b64"].(string)
		}
		if b64 != "" {
			decoded, derr := base64.StdEncoding.DecodeString(b64)
			if derr != nil {
				return nil, &UpstreamError{Message: "解码生成的图片失败"}
			}
			return decoded, nil
		}
		if imgURL, ok := item["url"].(string); ok && imgURL != "" {
			dlHeaders := make(http.Header)
			dlHeaders.Set("Accept", "image/*")
			dlHeaders.Set("User-Agent", UserAgent)
			dlStatus, _, dlBytes, dlErr := doRequestWithRetry(ctx, proxyURL, http.MethodGet, imgURL, dlHeaders, nil, timeoutSec)
			if dlErr != nil {
				return nil, &UpstreamError{Message: "下载图片失败：" + dlErr.Error()}
			}
			if dlStatus < 200 || dlStatus >= 300 {
				return nil, &UpstreamError{Message: fmt.Sprintf("下载图片失败：HTTP %d", dlStatus)}
			}
			if len(dlBytes) > maxImageBytes {
				return nil, &UpstreamError{Message: "生成的图片过大"}
			}
			return dlBytes, nil
		}
	}
	return nil, &UpstreamError{Message: "上游没有返回图片。"}
}
