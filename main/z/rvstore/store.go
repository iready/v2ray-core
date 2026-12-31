package rvstore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	pb "github.com/v2fly/v2ray-core/v5/main/z/proto"
	"google.golang.org/protobuf/proto"
)

const (
	dirName       = ".rv"
	agentFileName = "agent.json"
	systemDir     = "/root/.rv"
)

// V2Cache v2ray 配置缓存（原 config.dat 内容）。
type V2Cache struct {
	Token      string `json:"token,omitempty"`
	ConfigByte []byte `json:"config_byte,omitempty"`
	Version    int32  `json:"version,omitempty"`
}

// Runtime agent 运行时状态。
type Runtime struct {
	PID       int    `json:"pid,omitempty"`
	AdminPort int    `json:"admin_port,omitempty"`
	StartedAt string `json:"started_at,omitempty"`
}

// AgentFile ~/.rv/agent.json 完整结构。
type AgentFile struct {
	Connection      Connection     `json:"connection"`
	Tun             TunProfile     `json:"tun,omitempty"`
	LogProfile      LogProfile     `json:"log_profile,omitempty"`
	Mitm            MitmProfile    `json:"mitm,omitempty"`
	SiriLLM         SiriLLMProfile `json:"siri_llm,omitempty"`
	ProcessPriority string         `json:"process_priority,omitempty"`
	Cache           V2Cache        `json:"cache,omitempty"`
	Runtime         Runtime        `json:"runtime,omitempty"`
}

// Store 读写 ~/.rv/agent.json。
type Store struct {
	mu            sync.Mutex
	cachedPath    string
	cachedModTime time.Time
	cachedSize    int64
	cachedData    []byte

	tunCacheValid bool
	tunCacheToken string
	tunCacheVer   int32
	tunCacheLen   int
	tunCacheHas   bool
}

func NewStore() *Store { return &Store{} }

func ConfigDir() string {
	if explicit := strings.TrimSpace(os.Getenv("ROCKET_DATA_DIR")); explicit != "" {
		return filepath.Clean(explicit)
	}
	if useSystemConfigDir() {
		return systemDir
	}
	home := UserHomeDir()
	if home == "" {
		return systemDir
	}
	return filepath.Join(home, dirName)
}

func AgentPath() string {
	return filepath.Join(ConfigDir(), agentFileName)
}

func useSystemConfigDir() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if os.Getenv("HOME") == "" {
		return true
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return true
	}
	if _, err := os.Stat(home); os.IsNotExist(err) {
		return true
	}
	return false
}

func (s *Store) Load() (*AgentFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *Store) loadLocked() (*AgentFile, error) {
	path := AgentPath()
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			s.cachedPath = ""
			s.cachedData = nil
			return &AgentFile{Connection: DefaultConnection()}, nil
		}
		return nil, err
	}
	var data []byte
	if path == s.cachedPath && st.Size() == s.cachedSize && st.ModTime().Equal(s.cachedModTime) && s.cachedData != nil {
		data = s.cachedData
	} else {
		data, err = os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				return &AgentFile{Connection: DefaultConnection()}, nil
			}
			return nil, err
		}
		s.cachedPath = path
		s.cachedSize = st.Size()
		s.cachedModTime = st.ModTime()
		s.cachedData = data
	}
	// 空文件视同不存在：旧 WriteFile 在 SIGKILL 下会留下 0 字节截断结果。
	if len(bytes.TrimSpace(data)) == 0 {
		return &AgentFile{Connection: DefaultConnection()}, nil
	}
	var file AgentFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parse agent.json: %w", err)
	}
	file.Connection = normalizeConnection(file.Connection)
	file.Tun = normalizeTunProfile(file.Tun)
	file.LogProfile = normalizeLogProfile(file.LogProfile)
	file.Mitm = normalizeMitmProfile(file.Mitm)
	file.SiriLLM = normalizeSiriLLMProfile(file.SiriLLM)
	return &file, nil
}

func (s *Store) Save(file *AgentFile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked(file)
}

func (s *Store) saveLocked(file *AgentFile) error {
	dir := ConfigDir()
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	EnsureUserOwned(dir)
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	path := AgentPath()
	if err := writeFileAtomic(path, data, 0600); err != nil {
		return err
	}
	if st, err := os.Stat(path); err == nil {
		s.cachedPath = path
		s.cachedSize = st.Size()
		s.cachedModTime = st.ModTime()
		s.cachedData = data
	} else {
		s.cachedPath = ""
		s.cachedData = nil
	}
	if file.Cache.Version != s.tunCacheVer || file.Cache.Token != s.tunCacheToken || len(file.Cache.ConfigByte) != s.tunCacheLen {
		s.tunCacheValid = false
	}
	return nil
}

// writeFileAtomic 先写同目录临时文件再 rename，避免 O_TRUNC 后被强杀留下空 agent.json。
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	EnsureUserOwned(path)
	cleanup = false
	return nil
}

func (s *Store) LoadConnection() (Connection, error) {
	file, err := s.Load()
	if err != nil {
		return Connection{}, err
	}
	return file.Connection, nil
}

func (s *Store) SaveConnection(conn Connection) error {
	if err := conn.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadLocked()
	if err != nil {
		return err
	}
	file.Connection = conn
	return s.saveLocked(file)
}

func (s *Store) LoadTunProfile() (TunProfile, error) {
	file, err := s.Load()
	if err != nil {
		return TunProfile{}, err
	}
	return file.Tun, nil
}

func (s *Store) SaveTunProfile(profile TunProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadLocked()
	if err != nil {
		return err
	}
	file.Tun = normalizeTunProfile(profile)
	return s.saveLocked(file)
}

func (s *Store) LoadLogProfile() (LogProfile, error) {
	file, err := s.Load()
	if err != nil {
		return LogProfile{}, err
	}
	return file.LogProfile, nil
}

func (s *Store) SaveLogProfile(profile LogProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadLocked()
	if err != nil {
		return err
	}
	file.LogProfile = normalizeLogProfile(profile)
	return s.saveLocked(file)
}

func (s *Store) LoadMitmProfile() (MitmProfile, error) {
	file, err := s.Load()
	if err != nil {
		return MitmProfile{}, err
	}
	return file.Mitm, nil
}

func (s *Store) SaveMitmProfile(profile MitmProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadLocked()
	if err != nil {
		return err
	}
	file.Mitm = normalizeMitmProfile(profile)
	return s.saveLocked(file)
}

func (s *Store) LoadSiriLLMProfile() (SiriLLMProfile, error) {
	file, err := s.Load()
	if err != nil {
		return DefaultSiriLLMProfile(), err
	}
	return file.SiriLLM, nil
}

func (s *Store) SaveSiriLLMProfile(profile SiriLLMProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadLocked()
	if err != nil {
		return err
	}
	file.SiriLLM = normalizeSiriLLMProfile(profile)
	return s.saveLocked(file)
}

func (s *Store) SaveRuntime(rt Runtime) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadLocked()
	if err != nil {
		return err
	}
	file.Runtime = rt
	return s.saveLocked(file)
}

func (s *Store) HasConfigCache() bool {
	file, err := s.Load()
	if err != nil {
		return false
	}
	return len(file.Cache.ConfigByte) > 0
}

func (s *Store) LoadConfigCache() (*pb.SaveConf, error) {
	file, err := s.Load()
	if err != nil {
		return nil, err
	}
	return decodeConfigCache(file.Cache)
}

func decodeConfigCache(cache V2Cache) (*pb.SaveConf, error) {
	if len(cache.ConfigByte) == 0 {
		return nil, os.ErrNotExist
	}
	key := encryptionKey(cache.Token)
	decrypted, err := decryptConfig(cache.ConfigByte, key)
	if err != nil {
		return nil, fmt.Errorf("decrypt config: %w", err)
	}
	var config pb.GetConfigRes
	if err := proto.Unmarshal(decrypted, &config); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}
	return &pb.SaveConf{
		Token:  cache.Token,
		Config: &config,
	}, nil
}

// CachedConfigHasTUN 按缓存版本 memoize 解密结果，避免 /api/status 轮询反复 AES 解密与反序列化。
func (s *Store) CachedConfigHasTUN(check func(raw string) bool) (has bool, ok bool) {
	if check == nil {
		return false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadLocked()
	if err != nil || len(file.Cache.ConfigByte) == 0 {
		return false, false
	}
	if s.tunCacheValid &&
		s.tunCacheToken == file.Cache.Token &&
		s.tunCacheVer == file.Cache.Version &&
		s.tunCacheLen == len(file.Cache.ConfigByte) {
		return s.tunCacheHas, true
	}
	decoded, err := decodeConfigCache(file.Cache)
	if err != nil || decoded == nil || decoded.Config == nil {
		return false, false
	}
	found := false
	for _, item := range decoded.Config.Config {
		if item != nil && item.Config != "" && check(item.Config) {
			found = true
			break
		}
	}
	s.tunCacheValid = true
	s.tunCacheToken = file.Cache.Token
	s.tunCacheVer = file.Cache.Version
	s.tunCacheLen = len(file.Cache.ConfigByte)
	s.tunCacheHas = found
	return found, true
}

func (s *Store) SaveConfigCache(config *pb.GetConfigRes, token string) error {
	configData, err := proto.Marshal(config)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	encrypted, err := encryptConfig(configData, encryptionKey(token))
	if err != nil {
		return fmt.Errorf("encrypt config: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadLocked()
	if err != nil {
		return err
	}
	file.Cache = V2Cache{
		Token:      token,
		ConfigByte: encrypted,
		Version:    config.Version,
	}
	return s.saveLocked(file)
}

func (s *Store) LoadProcessPriority() string {
	file, err := s.Load()
	if err != nil {
		return ""
	}
	return file.ProcessPriority
}

func (s *Store) SaveProcessPriority(priority string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadLocked()
	if err != nil {
		return err
	}
	file.ProcessPriority = priority
	return s.saveLocked(file)
}

func NewRuntimeRecord(pid, adminPort int) Runtime {
	return Runtime{
		PID:       pid,
		AdminPort: adminPort,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
}
