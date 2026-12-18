// Package keyedlock provides context-aware in-process mutual exclusion by key.
package keyedlock

import (
	"context"
	"sync"
)

// Locker serializes callers that share a key. The zero value is ready to use.
type Locker struct {
	mu      sync.Mutex
	entries map[string]*entry
}

type entry struct {
	token chan struct{}
	refs  int
}

// Lock blocks until it owns key or ctx is done. It returns an idempotent
// unlock function that must be called once the protected work finishes.
func (l *Locker) Lock(ctx context.Context, key string) (func(), error) {
	l.mu.Lock()
	if l.entries == nil {
		l.entries = make(map[string]*entry)
	}
	e := l.entries[key]
	if e == nil {
		e = &entry{token: make(chan struct{}, 1)}
		e.token <- struct{}{}
		l.entries[key] = e
	}
	e.refs++
	l.mu.Unlock()

	select {
	case <-ctx.Done():
		l.release(key, e, false)
		return nil, ctx.Err()
	case <-e.token:
		var once sync.Once
		return func() { once.Do(func() { l.release(key, e, true) }) }, nil
	}
}

func (l *Locker) release(key string, e *entry, returnToken bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if returnToken {
		e.token <- struct{}{}
	}
	e.refs--
	if e.refs == 0 {
		delete(l.entries, key)
	}
}
