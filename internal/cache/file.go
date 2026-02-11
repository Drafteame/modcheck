package cache

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const defaultCacheDir = ".cache/modcheck"

// FileCache provides a simple file-based cache with TTL expiry.
// Cache entries are stored as JSON files under ~/.cache/modcheck/.
type FileCache struct {
	baseDir  string
	ttl      time.Duration
	disabled bool
}

// CacheOption configures a FileCache.
type CacheOption func(*FileCache)

// WithCacheDir overrides the cache directory.
func WithCacheDir(dir string) CacheOption {
	return func(c *FileCache) {
		c.baseDir = dir
	}
}

// WithTTL sets the cache TTL.
func WithTTL(ttl time.Duration) CacheOption {
	return func(c *FileCache) {
		c.ttl = ttl
	}
}

// WithDisabled disables the cache (all lookups return miss).
func WithDisabled(disabled bool) CacheOption {
	return func(c *FileCache) {
		c.disabled = disabled
	}
}

// NewFileCache creates a new file-based cache.
// The default directory is ~/.cache/modcheck/ with a 24-hour TTL.
func NewFileCache(opts ...CacheOption) (*FileCache, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		homeDir = os.TempDir()
	}

	c := &FileCache{
		baseDir: filepath.Join(homeDir, defaultCacheDir),
		ttl:     24 * time.Hour,
	}

	for _, opt := range opts {
		opt(c)
	}

	if !c.disabled {
		if err := os.MkdirAll(c.baseDir, 0755); err != nil {
			return nil, fmt.Errorf("creating cache directory: %w", err)
		}
	}

	return c, nil
}

// cacheEntry wraps a cached value with metadata.
type cacheEntry struct {
	Data      json.RawMessage `json:"data"`
	CachedAt  time.Time       `json:"cached_at"`
	ExpiresAt time.Time       `json:"expires_at"`
}

// Get retrieves a cached value. Returns the raw JSON data and true if found and not expired.
func (c *FileCache) Get(namespace, key string) ([]byte, bool) {
	if c.disabled {
		return nil, false
	}

	path := c.keyPath(namespace, key)

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}

	var entry cacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		// Corrupt entry — treat as miss
		return nil, false
	}

	if time.Now().After(entry.ExpiresAt) {
		// Expired — clean up
		os.Remove(path)
		return nil, false
	}

	return entry.Data, true
}

// Set stores a value in the cache.
func (c *FileCache) Set(namespace, key string, data []byte) error {
	if c.disabled {
		return nil
	}

	entry := cacheEntry{
		Data:      data,
		CachedAt:  time.Now(),
		ExpiresAt: time.Now().Add(c.ttl),
	}

	encoded, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshaling cache entry: %w", err)
	}

	path := c.keyPath(namespace, key)

	// Ensure the namespace directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("creating cache namespace directory: %w", err)
	}

	if err := os.WriteFile(path, encoded, 0644); err != nil {
		return fmt.Errorf("writing cache entry: %w", err)
	}

	return nil
}

// keyPath returns the file path for a cache key.
func (c *FileCache) keyPath(namespace, key string) string {
	// Sanitize the key to be filesystem-safe
	safeKey := sanitizeKey(key)
	return filepath.Join(c.baseDir, namespace, safeKey+".json")
}

// sanitizeKey makes a string safe for use as a filename.
func sanitizeKey(key string) string {
	// Replace slashes and other problematic characters
	replacer := strings.NewReplacer(
		"/", "_",
		"\\", "_",
		":", "_",
		"@", "_at_",
		" ", "_",
	)
	return replacer.Replace(key)
}
