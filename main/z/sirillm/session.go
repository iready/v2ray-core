package sirillm

import (
	"sync"
	"time"
)

const (
	sessionTTL        = 30 * time.Minute
	maxSessions       = 20
	maxSessionMsgs    = 20
	maxKeepPhotoChars = 4 * 1024 * 1024
)

type sessionRecord struct {
	id        string
	messages  []Message
	updatedAt time.Time
}

// SessionStore 线程安全的追问对话上下文存储。
type SessionStore struct {
	mu      sync.Mutex
	records map[string]*sessionRecord
}

func NewSessionStore() *SessionStore {
	return &SessionStore{records: make(map[string]*sessionRecord)}
}

// Recall 取回未过期的历史对话。
func (s *SessionStore) Recall(id string) []Message {
	if id == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(time.Now())
	rec, ok := s.records[id]
	if !ok {
		return nil
	}
	out := make([]Message, len(rec.messages))
	copy(out, rec.messages)
	return out
}

// Remember 保存追问上下文，并控制消息数量与照片总体积。
func (s *SessionStore) Remember(id string, messages []Message) {
	if id == "" || len(messages) == 0 {
		return
	}
	trimmed := messages
	if len(trimmed) > maxSessionMsgs {
		trimmed = trimmed[len(trimmed)-maxSessionMsgs:]
	}
	copied := make([]Message, len(trimmed))
	photoChars := 0
	for i, m := range trimmed {
		parts := make([]Part, len(m.Parts))
		copy(parts, m.Parts)
		for _, p := range parts {
			if p.Type == "image" {
				photoChars += len(p.Data)
			}
		}
		copied[i] = Message{Role: m.Role, Parts: parts}
	}
	// 超出照片预算时从最早的消息开始替换掉图片
	for i := 0; i < len(copied) && photoChars > maxKeepPhotoChars; i++ {
		for j := range copied[i].Parts {
			if copied[i].Parts[j].Type == "image" {
				photoChars -= len(copied[i].Parts[j].Data)
				copied[i].Parts[j] = Part{Type: "text", Text: ImageGone}
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.records == nil {
		s.records = make(map[string]*sessionRecord)
	}
	s.records[id] = &sessionRecord{id: id, messages: copied, updatedAt: now}
	s.pruneLocked(now)
}

func (s *SessionStore) pruneLocked(now time.Time) {
	for id, rec := range s.records {
		if now.Sub(rec.updatedAt) > sessionTTL {
			delete(s.records, id)
		}
	}
	for len(s.records) > maxSessions {
		var oldestID string
		var oldestTime time.Time
		for id, rec := range s.records {
			if oldestID == "" || rec.updatedAt.Before(oldestTime) {
				oldestID = id
				oldestTime = rec.updatedAt
			}
		}
		if oldestID != "" {
			delete(s.records, oldestID)
		} else {
			break
		}
	}
}
