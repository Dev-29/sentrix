package buffer

import (
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"uuid"

	"go.etcd.io/bbolt"

	"sentrix/internal/envelope"
)

var (
	bookmarks  = []byte("bookmarks")
	quarantine = []byte("quarantine")
)

// Bookmark records how far a source has been read.
type Bookmark struct {
	// GenerationID is part of every event ID. It identifies the file's content,
	// so that a new file at the same path gets new IDs.
	GenerationID string `json:"generation_id"`
	Offset       int64  `json:"offset"`
}

// Store is the agent's state file.
type Store struct {
	db *bbolt.DB
}

// Open opens or creates the state file in dir. Only its owner can read it.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}
	path := filepath.Join(dir, "agent.db")
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open %s (is another agent running?): %w", path, err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, name := range [][]byte{bookmarks, quarantine} {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("prepare %s: %w", path, err)
	}
	return &Store{db}, nil
}

// Close closes the state file.
func (s *Store) Close() error { return s.db.Close() }

// Bookmark returns the bookmark for a source. For a new source it first saves
// one with a fresh generation ID, so a crash can't lead to different event IDs
// for lines that were already read.
func (s *Store) Bookmark(source string) (Bookmark, error) {
	var b Bookmark
	err := s.db.Update(func(tx *bbolt.Tx) error {
		if data := tx.Bucket(bookmarks).Get([]byte(source)); data != nil {
			return json.Unmarshal(data, &b)
		}
		b = Bookmark{GenerationID: uuid.NewV4().String()}
		return put(tx, source, b)
	})
	if err != nil {
		return Bookmark{}, fmt.Errorf("read bookmark: %w", err)
	}
	return b, nil
}

// Save stores the bookmark for a source.
func (s *Store) Save(source string, b Bookmark) error {
	if err := s.db.Update(func(tx *bbolt.Tx) error { return put(tx, source, b) }); err != nil {
		return fmt.Errorf("save bookmark: %w", err)
	}
	return nil
}

func put(tx *bbolt.Tx, source string, b Bookmark) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return tx.Bucket(bookmarks).Put([]byte(source), data)
}

// Quarantine keeps an event the gateway refuses, so an operator can inspect it.
func (s *Store) Quarantine(e envelope.Envelope) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err := s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(quarantine).Put([]byte(e.EventID), data)
	}); err != nil {
		return fmt.Errorf("quarantine event: %w", err)
	}
	return nil
}
