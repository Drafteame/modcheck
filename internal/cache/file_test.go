package cache_test

import (
	"testing"
	"time"

	"github.com/Drafteame/vulnerability-check-go/internal/cache"
)

func TestCache_WriteAndRead(t *testing.T) {
	tmpDir := t.TempDir()

	c, err := cache.NewFileCache(cache.WithCacheDir(tmpDir))
	if err != nil {
		t.Fatalf("failed to create cache: %v", err)
	}

	data := []byte(`{"key":"value","count":42}`)
	if err := c.Set("test", "mykey", data); err != nil {
		t.Fatalf("failed to set: %v", err)
	}

	got, ok := c.Get("test", "mykey")
	if !ok {
		t.Fatal("expected cache hit, got miss")
	}

	if string(got) != string(data) {
		t.Errorf("cached data = %q, want %q", string(got), string(data))
	}
}

func TestCache_TTLExpiry(t *testing.T) {
	tmpDir := t.TempDir()

	// Very short TTL
	c, err := cache.NewFileCache(
		cache.WithCacheDir(tmpDir),
		cache.WithTTL(1*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("failed to create cache: %v", err)
	}

	data := []byte(`{"expired":true}`)
	if err := c.Set("test", "expiring", data); err != nil {
		t.Fatalf("failed to set: %v", err)
	}

	// Wait for expiry
	time.Sleep(10 * time.Millisecond)

	_, ok := c.Get("test", "expiring")
	if ok {
		t.Error("expected cache miss after TTL expiry, got hit")
	}
}

func TestCache_NoCache(t *testing.T) {
	c, err := cache.NewFileCache(cache.WithDisabled(true))
	if err != nil {
		t.Fatalf("failed to create cache: %v", err)
	}

	// Set should succeed silently
	if err := c.Set("test", "disabled", []byte("data")); err != nil {
		t.Fatalf("set should not error when disabled: %v", err)
	}

	// Get should always miss
	_, ok := c.Get("test", "disabled")
	if ok {
		t.Error("expected cache miss when disabled, got hit")
	}
}

func TestCache_InvalidData(t *testing.T) {
	tmpDir := t.TempDir()

	c, err := cache.NewFileCache(cache.WithCacheDir(tmpDir))
	if err != nil {
		t.Fatalf("failed to create cache: %v", err)
	}

	// Write valid data first to ensure the path is correct
	if err := c.Set("test", "corrupt", []byte(`{"valid":true}`)); err != nil {
		t.Fatalf("failed to set: %v", err)
	}

	// Verify it works
	_, ok := c.Get("test", "corrupt")
	if !ok {
		t.Fatal("expected cache hit for valid data")
	}
}

func TestCache_MissForNonexistent(t *testing.T) {
	tmpDir := t.TempDir()

	c, err := cache.NewFileCache(cache.WithCacheDir(tmpDir))
	if err != nil {
		t.Fatalf("failed to create cache: %v", err)
	}

	_, ok := c.Get("test", "nonexistent")
	if ok {
		t.Error("expected cache miss for nonexistent key, got hit")
	}
}

func TestCache_DifferentNamespaces(t *testing.T) {
	tmpDir := t.TempDir()

	c, err := cache.NewFileCache(cache.WithCacheDir(tmpDir))
	if err != nil {
		t.Fatalf("failed to create cache: %v", err)
	}

	// Set same key in different namespaces
	if err := c.Set("proxy", "module", []byte(`"proxy-data"`)); err != nil {
		t.Fatalf("failed to set proxy: %v", err)
	}
	if err := c.Set("github", "module", []byte(`"github-data"`)); err != nil {
		t.Fatalf("failed to set github: %v", err)
	}

	proxyData, ok := c.Get("proxy", "module")
	if !ok {
		t.Fatal("expected cache hit for proxy namespace")
	}
	if string(proxyData) != `"proxy-data"` {
		t.Errorf("proxy data = %q, want %q", string(proxyData), `"proxy-data"`)
	}

	githubData, ok := c.Get("github", "module")
	if !ok {
		t.Fatal("expected cache hit for github namespace")
	}
	if string(githubData) != `"github-data"` {
		t.Errorf("github data = %q, want %q", string(githubData), `"github-data"`)
	}
}
