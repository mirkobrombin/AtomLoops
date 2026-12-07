package main

import "testing"

func TestReleaseFeedPerArch(t *testing.T) {
	feeds := "x86_64=https://feed.example/stable,aarch64=https://feed.example/stable/aarch64"
	if got, err := releaseFeed("", feeds, "x86_64"); err != nil || got != "https://feed.example/stable" {
		t.Fatalf("x86_64 feed: %q %v", got, err)
	}
	if got, err := releaseFeed("", feeds, "aarch64"); err != nil || got != "https://feed.example/stable/aarch64" {
		t.Fatalf("aarch64 feed: %q %v", got, err)
	}
	if got, err := releaseFeed("https://other.example", feeds, "aarch64"); err != nil || got != "https://other.example" {
		t.Fatalf("explicit feed: %q %v", got, err)
	}
	if _, err := releaseFeed("", feeds, "riscv64"); err == nil {
		t.Fatal("found a feed for an architecture that has none")
	}
	if _, err := releaseFeed("", "", "x86_64"); err == nil {
		t.Fatal("found a feed with none configured")
	}
}
