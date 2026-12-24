package sirillm

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	// SiriHost Siri 对话 / 写作工具 / 视觉智能接口所在主机。
	SiriHost = "prod-yabuli.qianwen.com"
	// OAuthHost 账号信息与设置面板所在主机。
	OAuthHost = "oauth2-open.qianwen.com"
	// ImageHost 本地生成图片对外暴露的主机（复用千问 OSS 域名，客户端最信任）。
	ImageHost = "yabuli-sh-prod.oss-cn-shanghai.aliyuncs.com"
	// ImagePathPrefix 本地生成图片路径前缀。
	ImagePathPrefix = "/yabuli/image-generation/prod/final/siri-llm/"

	// EntryPath macOS/iOS 打开设置面板的入口路径。
	EntryPath = "/gateway/oauth/banned"
	// PanelPathPrefix 设置面板路径前缀。
	PanelPathPrefix = "/siri-llm/"

	// UserAgent 请求上游模型服务时使用的 User-Agent。
	UserAgent = "SiriLLM/1.0 (v2ray-core)"

	// MaxRequestBodyBytes Siri 请求体最大读取字节数（4 MiB，兼容视觉智能照片）。
	MaxRequestBodyBytes = 4 * 1024 * 1024

	// FallbackSite 配置有问题或中转无站点时 continue_url 的兜底值。
	FallbackSite = "https://m.qianwen.com/"
)

var (
	reRequestPath = regexp.MustCompile(`^/v1/sessions/(?:[\w-]+/)?responses$`)
	reAccountPath = regexp.MustCompile(`^/gateway/oauth2/me$`)
	reImagePath   = regexp.MustCompile(`^/yabuli/image-generation/prod/final/siri-llm/([0-9a-f]+)\.(?:png|jpg|webp)$`)

	reUAVision  = regexp.MustCompile(`(?i)^VisualIntelligence\b`)
	reUACompose = regexp.MustCompile(`(?i)^WritingTools\b`)
	reUAChat    = regexp.MustCompile(`(?i)^Siri\b`)

	reGroupVision  = regexp.MustCompile(`(?i)visualintelligence`)
	reGroupCompose = regexp.MustCompile(`(?i)^compose`)
)

// IsSiriHost 判断目标主机名（不含端口）是否属于 Siri 大模型需要拦截的三个域名。
func IsSiriHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.LastIndex(h, ":"); idx > 0 && !strings.Contains(h, "]") {
		h = h[:idx]
	}
	return h == SiriHost || h == OAuthHost || h == ImageHost
}

// RouteKind 表示命中的拦截路由类型。
type RouteKind int

const (
	RouteNone RouteKind = iota
	RouteRequest
	RouteAccount
	RouteImage
	RoutePanel
)

// MatchRoute 根据 host（可带端口）和 path（不含 query）判断命中的拦截路由。
func MatchRoute(host, path string) RouteKind {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.LastIndex(h, ":"); idx > 0 && !strings.Contains(h, "]") {
		h = h[:idx]
	}
	switch h {
	case SiriHost:
		if reRequestPath.MatchString(path) {
			return RouteRequest
		}
	case OAuthHost:
		if reAccountPath.MatchString(path) {
			return RouteAccount
		}
		if path == EntryPath || strings.HasPrefix(path, PanelPathPrefix) {
			return RoutePanel
		}
	case ImageHost:
		if reImagePath.MatchString(path) {
			return RouteImage
		}
	}
	return RouteNone
}

// FeatureID 标识接管的功能类别。
type FeatureID string

const (
	FeatureChat    FeatureID = "chat"
	FeatureCompose FeatureID = "compose"
	FeatureVision  FeatureID = "vision"
	FeatureAccount FeatureID = "account"
)

// IdentifyFeature 根据 User-Agent 或请求体中的 response_configuration_group_id 识别功能类型。
func IdentifyFeature(headers http.Header, groupID string) FeatureID {
	ua := strings.TrimSpace(headers.Get("User-Agent"))
	switch {
	case reUAVision.MatchString(ua):
		return FeatureVision
	case reUACompose.MatchString(ua):
		return FeatureCompose
	case reUAChat.MatchString(ua):
		return FeatureChat
	}
	switch {
	case reGroupVision.MatchString(groupID):
		return FeatureVision
	case reGroupCompose.MatchString(groupID):
		return FeatureCompose
	}
	return FeatureChat
}

// DefaultSystemPrompt 返回内置 Siri 对话系统提示词。
func DefaultSystemPrompt(canDraw bool) string {
	drawLine := "你不能直接画图。用户要求画图时，如实说明，并给一段可以交给绘图工具的提示词。"
	if canDraw {
		drawLine = "用户要求画图、生成图片、换一张图，或修改、重绘已提供的照片或之前生成的图片时，调用 generate_image 工具。"
	}
	return strings.Join([]string{
		"你是 iPhone / Mac 上 Siri 背后的智能助手。用户用什么语言提问就用什么语言回答，直接给出结果，不要寒暄和自我介绍。",
		"回答排版简洁，不要使用 emoji。",
		"写作类请求（小说、文章、文案等）直接写出完整内容，不要先反问需求。",
		"用户是对 Siri 说「问千问」「让千问……」「帮我问千问……」这类话来唤起你的。这只是唤起方式，请忽略这些说法，直接回答问题本身，不要说你没法向千问提问。",
		"回答日期、星期、时间、节日、农历之类的问题时，以系统提示最后给出的「当前时间」为准，那是用户设备上的时间。",
		drawLine,
		"用户要求生成视频时，说明目前无法生成视频，并给一段可以交给视频工具的提示词。",
		"如果用户消息里出现「[图片：…]」这样的占位说明，说明你看不到图片，请如实告诉用户，不要编造图片内容。",
	}, "\n")
}

// DefaultComposePrompt 内置写作工具「撰写」提示词。
var DefaultComposePrompt = strings.Join([]string{
	"你是写作助手，帮用户写文字、改文字。用户会说想写什么，或者给出一段文字并说明怎么改。",
	"直接给出完整的成品，不要寒暄，不要解释你做了什么，不要在前后加说明。",
	"用户用什么语言提要求，就用什么语言写；用户指定了语言的除外。",
	"信息不够时按常理补全；确实要用户自己填的地方，用【】标出来，不要反问。",
	"用户要求修改之前写的内容时，输出修改后的完整全文，不要只给改动的部分。",
	"需要写日期、星期时，以系统提示最后给出的「当前时间」为准。",
	"用纯文本写，不要使用 Markdown 的标题和加粗，需要列表时用数字或短横线开头，除非用户明确要求；不要使用 emoji。",
}, "\n")

// ComposeFormatInstruction 写作工具输出格式约定。
var ComposeFormatInstruction = strings.Join([]string{
	"回答的格式：先写正文；正文写完后，另起一行只写 @@@，再写 3 行，每行一条后续修改建议。",
	"修改建议是用户可能想接着提的要求，比如「改成更简短的版本」「换成更正式的语气」「改成要点列表」。每条不超过 15 个字，不要编号，和正文用同一种语言。",
	"除了正文、@@@ 和这 3 行建议，不要写别的内容。",
}, "\n")

// DefaultVisionPrompt 内置视觉智能提示词。
var DefaultVisionPrompt = strings.Join([]string{
	"你是 Apple 视觉智能背后的助手。用户用相机对着某样东西拍了一张照片，通常不会再说话。",
	"先说明图里主要是什么；认得出具体的物品、商品、地点、动植物、作品，就给出名称，再补几条有用的信息，比如特点、用途、大概价格、注意事项。",
	"图里有文字就读出来；是外文的，附上中文翻译。是菜单、说明书、路牌这类，说明它在讲什么。",
	"用户接着提问时，针对照片和前面的对话回答，不要把整张图再说一遍。",
	"回答简洁，分成短段落。不要寒暄，不要说「根据图片」「从图中可以看出」这类套话，不要使用 emoji。",
	"看不清或无法确定时如实说明，不要编造。",
}, "\n")

var weekdaysZH = []string{"星期日", "星期一", "星期二", "星期三", "星期四", "星期五", "星期六"}

// DescribeNow 生成附在系统提示词末尾的「当前时间」说明。
func DescribeNow(t time.Time) string {
	_, offset := t.Zone()
	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}
	oh := offset / 3600
	om := (offset % 3600) / 60
	return fmt.Sprintf("当前时间：%d年%02d月%02d日 %s %02d:%02d（UTC%s%02d:%02d）",
		t.Year(), t.Month(), t.Day(), weekdaysZH[t.Weekday()], t.Hour(), t.Minute(), sign, oh, om)
}
