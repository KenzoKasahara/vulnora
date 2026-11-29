package auth

import (
	"sync"
	"time"
)

// ログインの失敗が続いたときの待ち時間（要件定義書 v4 15章「Phase 4 の着手時に決めたこと」）。
// 5回続けて失敗したら1分待たせ、以後は失敗のたびに倍にする。最長は 15 分。
const (
	throttleFreeFailures = 5
	throttleBaseWait     = time.Minute
	throttleMaxWait      = 15 * time.Minute
	// throttleForget は、最後の失敗からこの時間がたったら、失敗の回数を忘れる時間。
	throttleForget = 24 * time.Hour
	// throttleMaxKeys は、覚えておくログインの ID の数の上限。でたらめな ID を大量に送られても、メモリを使い切らないようにする。
	throttleMaxKeys = 10000
)

// Throttle は、ログインの ID（メールアドレス）ごとにログインの失敗を数え、続いたら待たせる。
//
// 実在しない ID でも同じように数える。実在する利用者だけを待たせると、
// 待たされるかどうかでアカウントの有無が分かってしまうため。
// 回数はメモリに置く。サーバーを再起動すると忘れるが、再起動できる人はログインを試す必要が無い。
type Throttle struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]*throttleEntry
}

type throttleEntry struct {
	failures    int
	lastFailure time.Time
	lockedUntil time.Time
}

// NewThrottle は Throttle を返す。
func NewThrottle() *Throttle {
	return NewThrottleWithClock(time.Now)
}

// NewThrottleWithClock は、時刻を now から取る Throttle を返す。テストで待ち時間を進めるために使う。
func NewThrottleWithClock(now func() time.Time) *Throttle {
	return &Throttle{now: now, entries: map[string]*throttleEntry{}}
}

// Wait は、key がいまログインを試せるなら 0 を、待たせるなら残りの時間を返す。
func (t *Throttle) Wait(key string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[key]
	if e == nil {
		return 0
	}
	if d := e.lockedUntil.Sub(t.now()); d > 0 {
		return d
	}
	return 0
}

// Fail は key の失敗を1回数える。待たせている間の失敗は数えない（Wait で先に断るため、ここには来ない）。
func (t *Throttle) Fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	e := t.entries[key]
	if e != nil && now.Sub(e.lastFailure) > throttleForget {
		e = nil
	}
	if e == nil {
		if len(t.entries) >= throttleMaxKeys {
			t.evict(now)
		}
		e = &throttleEntry{}
		t.entries[key] = e
	}
	e.failures++
	e.lastFailure = now
	if e.failures >= throttleFreeFailures {
		wait := throttleBaseWait
		for i := throttleFreeFailures; i < e.failures && wait < throttleMaxWait; i++ {
			wait *= 2
		}
		e.lockedUntil = now.Add(min(wait, throttleMaxWait))
	}
}

// Reset は key の失敗の回数を忘れる（ログインに成功したとき）。
func (t *Throttle) Reset(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, key)
}

// evict は、古い記録を消して場所を空ける。それでも空かなければ、最後の失敗が最も古いものを1つ消す。
func (t *Throttle) evict(now time.Time) {
	var oldestKey string
	var oldest time.Time
	for k, e := range t.entries {
		if now.Sub(e.lastFailure) > throttleForget {
			delete(t.entries, k)
			continue
		}
		if oldestKey == "" || e.lastFailure.Before(oldest) {
			oldestKey, oldest = k, e.lastFailure
		}
	}
	if len(t.entries) >= throttleMaxKeys && oldestKey != "" {
		delete(t.entries, oldestKey)
	}
}
