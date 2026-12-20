package graph

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ErrNotFound indicates a requested graph or manifest object does not exist in a ByteStore.
var ErrNotFound = errors.New("graph object not found")

// ByteStore provides read-only access to graph and manifest objects without cloud SDK coupling.
type ByteStore interface {
	Get(ctx context.Context, key string) (io.ReadCloser, error)
}

// FileStore reads graph objects from a local directory (or a single file for direct inspection).
type FileStore struct {
	RootDir    string
	SingleFile string
}

// NewFileStore creates a FileStore rooted at dir.
func NewFileStore(dir string) *FileStore {
	return &FileStore{RootDir: strings.TrimSpace(dir)}
}

// NewSingleFileStore creates a FileStore that serves the same local file for graph requests
// and returns ErrNotFound for missing manifest keys.
func NewSingleFileStore(filePath string) *FileStore {
	return &FileStore{SingleFile: strings.TrimSpace(filePath)}
}

// Get opens key relative to RootDir using safe path containment (os.OpenRoot).
func (s *FileStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	if s == nil {
		return nil, ErrNotFound
	}
	cleanKey := strings.TrimLeft(strings.TrimSpace(key), "/")
	if cleanKey == "" {
		return nil, ErrNotFound
	}
	if s.SingleFile != "" {
		if strings.EqualFold(filepath.Base(cleanKey), filepath.Base(s.SingleFile)) || cleanKey == DefaultGlobalGraphKey {
			f, err := os.Open(s.SingleFile)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return nil, ErrNotFound
				}
				return nil, err
			}
			return f, nil
		}
		return nil, ErrNotFound
	}
	if s.RootDir == "" {
		return nil, ErrNotFound
	}
	root, err := os.OpenRoot(s.RootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.FromSlash(cleanKey))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return f, nil
}

// HTTPStore fetches graph objects over HTTP(S) from a base URL (or a single object URL).
type HTTPStore struct {
	BaseURL   string
	SingleURL string
	Client    *http.Client
	Headers   map[string]string
}

// NewHTTPStore constructs an HTTPStore rooted at baseURL.
func NewHTTPStore(baseURL string, client *http.Client) (*HTTPStore, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("graph http store requires valid http(s) URL, got %q", baseURL)
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &HTTPStore{BaseURL: trimmed, Client: client}, nil
}

// NewSingleURLStore constructs an HTTPStore serving a single graph URL.
func NewSingleURLStore(rawURL string, client *http.Client) (*HTTPStore, error) {
	trimmed := strings.TrimSpace(rawURL)
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("graph http store requires valid http(s) URL, got %q", rawURL)
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &HTTPStore{SingleURL: trimmed, Client: client}, nil
}

// Get retrieves key from the HTTP endpoint, mapping 404 to ErrNotFound.
func (s *HTTPStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if s == nil {
		return nil, ErrNotFound
	}
	cleanKey := strings.TrimLeft(strings.TrimSpace(key), "/")
	if cleanKey == "" {
		return nil, ErrNotFound
	}
	var target string
	if s.SingleURL != "" {
		if cleanKey == DefaultGlobalGraphKey || strings.HasSuffix(s.SingleURL, cleanKey) {
			target = s.SingleURL
		} else {
			return nil, ErrNotFound
		}
	} else {
		if s.BaseURL == "" {
			return nil, ErrNotFound
		}
		target = s.BaseURL + "/" + cleanKey
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range s.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	hc := s.Client
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("graph http get %q status %d: %s", cleanKey, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

// MemStore is a thread-safe in-memory ByteStore for tests and embedded graphs.
type MemStore struct {
	mu      sync.RWMutex
	objects map[string][]byte
}

// NewMemStore returns an empty MemStore.
func NewMemStore() *MemStore {
	return &MemStore{objects: make(map[string][]byte)}
}

// Put stores a copy of data at key.
func (m *MemStore) Put(key string, data []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cleanKey := strings.TrimLeft(strings.TrimSpace(key), "/")
	cp := make([]byte, len(data))
	copy(cp, data)
	m.objects[cleanKey] = cp
}

// Get returns a reader over the stored bytes at key or ErrNotFound.
func (m *MemStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cleanKey := strings.TrimLeft(strings.TrimSpace(key), "/")
	data, ok := m.objects[cleanKey]
	if !ok {
		return nil, ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

// OpenStoreFromLocation opens a FileStore or HTTPStore from a local path or HTTP(S) URL.
func OpenStoreFromLocation(location string, defaultGraphKey string) (ByteStore, string, error) {
	loc := strings.TrimSpace(location)
	if loc == "" {
		return nil, "", errors.New("graph location is required")
	}
	lower := strings.ToLower(loc)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if strings.HasSuffix(lower, ".json") {
			s, err := NewSingleURLStore(loc, nil)
			if err != nil {
				return nil, "", err
			}
			key := strings.TrimLeft(strings.TrimSpace(defaultGraphKey), "/")
			if key == "" {
				key = DefaultGlobalGraphKey
			}
			return s, key, nil
		}
		s, err := NewHTTPStore(loc, nil)
		if err != nil {
			return nil, "", err
		}
		return s, defaultGraphKey, nil
	}
	info, err := os.Stat(loc)
	if err != nil {
		return nil, "", err
	}
	if info.IsDir() {
		return NewFileStore(loc), defaultGraphKey, nil
	}
	return NewSingleFileStore(loc), filepath.Base(loc), nil
}
