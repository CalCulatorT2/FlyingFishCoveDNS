package ss

import "sync"

type salt [32]byte

const replayLimit = 65536

// Each server owns a bounded, exact history of authenticated incoming salts
// and locally generated outgoing salts. Keep separate eviction queues so
// sending replies does not shorten the inbound replay window. Check both
// directions atomically to reject reflected traffic as well as duplicates.
type replayWindow struct {
	mu      sync.Mutex
	seen    map[salt]struct{}
	in, out saltQueue
}

type saltQueue struct {
	ring []salt
	next int
}

func (w *replayWindow) accept(s salt) bool {
	return w.reserve(s, &w.in)
}

func (w *replayWindow) issue(s salt) bool {
	return w.reserve(s, &w.out)
}

func (w *replayWindow) reserve(s salt, q *saltQueue) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen == nil {
		w.seen = make(map[salt]struct{})
	}
	if _, exists := w.seen[s]; exists {
		return false
	}
	if len(q.ring) == replayLimit {
		delete(w.seen, q.ring[q.next])
		q.ring[q.next] = s
		q.next = (q.next + 1) % replayLimit
	} else {
		q.ring = append(q.ring, s)
	}
	w.seen[s] = struct{}{}
	return true
}
