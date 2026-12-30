package buffer

import (
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.etcd.io/bbolt"

	"sentrix/internal/envelope"
)

// ErrFull means a batch doesn't fit until older ones have been delivered.
var ErrFull = errors.New("the disk buffer is full")

var (
	batches     = []byte("batches")    // sequence number -> compressed batch
	files       = []byte("files")      // source -> generation ID -> Bookmark
	quarantine  = []byte("quarantine") // event ID -> envelope
	meta        = []byte("meta")
	lastEventAt = []byte("last_event_at")
)

// FileID identifies a file on this machine, whatever its name is. The system
// can give the same ID to a new file once the old one is deleted.
type FileID struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// Bookmark records how far one file, or the journal, has been read.
type Bookmark struct {
	// GenerationID is part of every event ID. It stands for the file's content,
	// so that a new file at the same path gets new IDs.
	GenerationID string `json:"generation_id"`
	FileID       FileID `json:"file_id"`
	Offset       int64  `json:"offset"`
	// Fingerprint is a hash of the first FingerprintSize bytes of the file and
	// of as many bytes before Offset. It shows whether a file with the same ID
	// still has the same content.
	Fingerprint     []byte `json:"fingerprint"`
	FingerprintSize int64  `json:"fingerprint_size"`
	// Finished means the file was rotated away and then read to its end.
	Finished bool `json:"finished"`
	// MissingSince is set while no file on disk matches the bookmark.
	MissingSince time.Time `json:"missing_since,omitzero"`

	// Cursor names the journal entry that was read last. While there is none,
	// reading starts at Since. Files use neither.
	Cursor string    `json:"cursor,omitzero"`
	Since  time.Time `json:"since,omitzero"`
}

// Store is the agent's state file. It is safe for concurrent use.
type Store struct {
	db  *bbolt.DB
	max int64

	mu      sync.Mutex
	bytes   int64
	changed chan struct{} // closed and replaced when a batch is added or removed
}

// Open opens or creates the state file in dir. Only its owner can read it. The
// batches in it may take up maxBytes.
func Open(dir string, maxBytes int64) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}
	path := filepath.Join(dir, "agent.db")
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{
		Timeout: 5 * time.Second,
		// After a long outage most of the file is free pages. Without these two
		// settings every commit would write the whole list of them.
		NoFreelistSync: true,
		FreelistType:   bbolt.FreelistMapType,
	})
	if err != nil {
		return nil, fmt.Errorf("open %s (is another agent running?): %w", path, err)
	}
	s := &Store{db: db, max: maxBytes, changed: make(chan struct{})}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, name := range [][]byte{batches, files, quarantine, meta} {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return err
			}
		}
		count := func(_, v []byte) error {
			s.bytes += int64(len(v))
			return nil
		}
		return errors.Join(tx.Bucket(batches).ForEach(count), tx.Bucket(quarantine).ForEach(count))
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("prepare %s: %w", path, err)
	}
	return s, nil
}

// Close closes the state file.
func (s *Store) Close() error { return s.db.Close() }

// Changed returns a channel that is closed at the next Append or Remove. Get it
// before checking the state, or a change in between can be missed.
func (s *Store) Changed() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changed
}

// resized records a committed change in size. The caller holds s.mu.
func (s *Store) resized(delta int64) {
	s.bytes += delta
	close(s.changed)
	s.changed = make(chan struct{})
}

// Append saves a compressed batch together with the bookmark after its last
// event. Both are on disk when it returns nil, or neither is. It returns ErrFull
// if the batch doesn't fit.
func (s *Store) Append(batch []byte, lastEvent time.Time, source string, b Bookmark) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bytes+int64(len(batch)) > s.max {
		return ErrFull
	}
	err := s.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(batches)
		n, err := bucket.NextSequence()
		if err != nil {
			return err
		}
		if err := bucket.Put(binary.BigEndian.AppendUint64(nil, n), batch); err != nil {
			return err
		}
		at, err := lastEvent.MarshalBinary()
		if err != nil {
			return err
		}
		if err := tx.Bucket(meta).Put(lastEventAt, at); err != nil {
			return err
		}
		return putBookmarks(tx, source, b)
	})
	if err != nil {
		return fmt.Errorf("buffer batch: %w", err)
	}
	s.resized(int64(len(batch)))
	return nil
}

// Oldest returns the batch that has waited longest, or a nil batch if there is
// none.
func (s *Store) Oldest() (id uint64, batch []byte, err error) {
	err = s.db.View(func(tx *bbolt.Tx) error {
		if k, v := tx.Bucket(batches).Cursor().First(); k != nil {
			id, batch = binary.BigEndian.Uint64(k), append([]byte{}, v...)
		}
		return nil
	})
	if err != nil {
		return 0, nil, fmt.Errorf("read buffered batch: %w", err)
	}
	return id, batch, nil
}

// Remove deletes a batch once the gateway has confirmed it. In the same
// transaction it quarantines the events the gateway refused for good, so that an
// operator can inspect them. They count towards the size limit.
func (s *Store) Remove(id uint64, refused []envelope.Envelope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var delta int64
	err := s.db.Update(func(tx *bbolt.Tx) error {
		delta = 0
		key := binary.BigEndian.AppendUint64(nil, id)
		delta -= int64(len(tx.Bucket(batches).Get(key)))
		if err := tx.Bucket(batches).Delete(key); err != nil {
			return err
		}
		for _, e := range refused {
			data, err := json.Marshal(e)
			if err != nil {
				return err
			}
			id := []byte(e.EventID)
			delta += int64(len(data) - len(tx.Bucket(quarantine).Get(id)))
			if err := tx.Bucket(quarantine).Put(id, data); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("remove delivered batch: %w", err)
	}
	s.resized(delta)
	return nil
}

// Bytes returns the size of everything buffered.
func (s *Store) Bytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytes
}

// Usage returns the size of everything buffered, the limit, and when the newest
// event was collected. That time is zero before the first event.
func (s *Store) Usage() (bytes, limit int64, lastEvent time.Time, err error) {
	err = s.db.View(func(tx *bbolt.Tx) error {
		if data := tx.Bucket(meta).Get(lastEventAt); data != nil {
			return lastEvent.UnmarshalBinary(data)
		}
		return nil
	})
	return s.Bytes(), s.max, lastEvent, err
}

// Bookmarks returns the bookmarks of a source. known is false until the first
// UpdateBookmarks or Append for it.
func (s *Store) Bookmarks(source string) (marks []Bookmark, known bool, err error) {
	err = s.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(files).Bucket([]byte(source))
		if bucket == nil {
			return nil
		}
		known = true
		return bucket.ForEach(func(_, v []byte) error {
			var b Bookmark
			if err := json.Unmarshal(v, &b); err != nil {
				return err
			}
			marks = append(marks, b)
			return nil
		})
	})
	if err != nil {
		return nil, false, fmt.Errorf("read bookmarks: %w", err)
	}
	return marks, known, nil
}

// UpdateBookmarks saves and removes bookmarks of a source in one transaction.
func (s *Store) UpdateBookmarks(source string, save []Bookmark, removeGenerations []string) error {
	err := s.db.Update(func(tx *bbolt.Tx) error {
		if err := putBookmarks(tx, source, save...); err != nil {
			return err
		}
		for _, id := range removeGenerations {
			if err := tx.Bucket(files).Bucket([]byte(source)).Delete([]byte(id)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("save bookmarks: %w", err)
	}
	return nil
}

func putBookmarks(tx *bbolt.Tx, source string, marks ...Bookmark) error {
	bucket, err := tx.Bucket(files).CreateBucketIfNotExists([]byte(source))
	if err != nil {
		return err
	}
	for _, b := range marks {
		data, err := json.Marshal(b)
		if err != nil {
			return err
		}
		if err := bucket.Put([]byte(b.GenerationID), data); err != nil {
			return err
		}
	}
	return nil
}
