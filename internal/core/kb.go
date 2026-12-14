package core

import (
	"context"
	"time"
)

type KBReader interface {
	List(ctx context.Context, q KBQuery) ([]KBEntryMeta, error)
	Read(ctx context.Context, id string) (KBEntry, error)
	Search(ctx context.Context, query string, opts KBSearchOpts) ([]KBEntry, error)
}

type KBWriter interface {
	Write(ctx context.Context, entry KBEntry) error
	Delete(ctx context.Context, id string) error
}

type KBStore interface {
	KBReader
	Name() string
	Info(ctx context.Context) (KBInfo, error)
}

type KBEntryMeta struct {
	ID         string    `json:"id"`
	Title      string    `json:"title"`
	Tags       []string  `json:"tags,omitempty"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at,omitempty"`
}

type KBEntry struct {
	KBEntryMeta
	Content string `json:"content"`
}

type KBInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	EntryCount  int    `json:"entry_count"`
	Backend     string `json:"backend"`
}

type KBQuery struct {
	Prefix string   `json:"prefix,omitempty"`
	Tags   []string `json:"tags,omitempty"`
	Limit  int      `json:"limit,omitempty"`
}

type KBSearchOpts struct {
	MaxResults int    `json:"max_results,omitempty"`
	FileGlob   string `json:"file_glob,omitempty"`
}
