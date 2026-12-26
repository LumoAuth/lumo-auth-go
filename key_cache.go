package lumoauth

import (
	"context"
	"sync"
	"time"
)

// Limits of a cached key set.
const (
	// keySetMaxAge is the longest time for which a key set is used before it
	// is fetched again, so that a key that LumoAuth withdrew stops working.
	keySetMaxAge = 10 * time.Minute
	// keySetMaxStale is how long after the last successful fetch the keys
	// may still be used while the key set cannot be read.
	keySetMaxStale = time.Hour
	// fetchRetryAfter is how long a failed fetch is remembered.
	fetchRetryAfter = 30 * time.Second
	// fetchTimeout limits one fetch, whatever the request that caused it does.
	fetchTimeout = 10 * time.Second
)

// keySetTTL is the time for which a cache uses a key set: ttl, and
// keySetMaxAge for 0 and for every longer time.
func keySetTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 || ttl > keySetMaxAge {
		return keySetMaxAge
	}
	return ttl
}

// fetchCache keeps one document that is read over the network. Anyone can
// cause a read by sending a token, so:
//   - concurrent callers share one fetch, which does not end with the
//     request that caused it;
//   - a failed fetch is not repeated for fetchRetryAfter;
//   - while fetches fail, the last value stays usable for maxStale after it
//     was fetched. After that the caller gets the error of the fetch.
type fetchCache[T any] struct {
	maxAge   time.Duration
	maxStale time.Duration

	mu        sync.Mutex
	value     T
	fetchedAt time.Time // of the last successful fetch; zero without a value
	failure   error     // of the last fetch, nil when it succeeded
	failedAt  time.Time
	refetchAt time.Time // of the last refetch for an unknown kid
	running   *fetchRun[T]
}

// fetchRun is one fetch in progress. value and err are set before done is
// closed.
type fetchRun[T any] struct {
	done  chan struct{}
	value T
	err   error
}

// get returns the kept value, and fetches it when it is missing or old.
func (c *fetchCache[T]) get(ctx context.Context, fetch func(context.Context) (T, error)) (T, error) {
	c.mu.Lock()
	if c.youngerThan(c.maxAge) {
		defer c.mu.Unlock()
		return c.value, nil
	}
	if c.failure != nil && time.Since(c.failedAt) < fetchRetryAfter {
		defer c.mu.Unlock()
		return c.valueOr(c.failure)
	}
	run := c.start(ctx, fetch)
	c.mu.Unlock()

	value, err := run.wait(ctx)
	if err != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.valueOr(err)
	}
	return value, nil
}

// refetch fetches the document again although the kept value is not old,
// because a token names a kid that the kept key set does not have. It does so
// at most once per unknownKidRefetchInterval, and gives the outcome of the
// last fetch in between. A failed fetch is an error here: nobody can say
// whether the key exists. The kept value stays for other tokens.
func (c *fetchCache[T]) refetch(ctx context.Context, fetch func(context.Context) (T, error)) (T, error) {
	c.mu.Lock()
	if c.running == nil && !c.refetchAt.IsZero() && time.Since(c.refetchAt) < unknownKidRefetchInterval {
		defer c.mu.Unlock()
		if c.failure != nil {
			var none T
			return none, c.failure
		}
		return c.value, nil
	}
	if c.running == nil {
		c.refetchAt = time.Now()
	}
	run := c.start(ctx, fetch)
	c.mu.Unlock()
	return run.wait(ctx)
}

// start returns the fetch in progress, or starts one. The caller holds mu.
func (c *fetchCache[T]) start(ctx context.Context, fetch func(context.Context) (T, error)) *fetchRun[T] {
	if c.running != nil {
		return c.running
	}
	run := &fetchRun[T]{done: make(chan struct{})}
	c.running = run
	go func() {
		// The values of the context (the trace) stay, its end does not.
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		defer cancel()
		value, err := fetch(fetchCtx)

		c.mu.Lock()
		defer c.mu.Unlock()
		run.value, run.err = value, err
		c.running = nil
		if c.failure = err; err != nil {
			c.failedAt = time.Now()
		} else {
			c.value, c.fetchedAt = value, time.Now()
		}
		close(run.done)
	}()
	return run
}

func (r *fetchRun[T]) wait(ctx context.Context) (T, error) {
	select {
	case <-r.done:
		return r.value, r.err
	case <-ctx.Done():
		var none T
		return none, newNetworkError("the request ended before the answer arrived: "+ctx.Err().Error(), ctx.Err())
	}
}

// youngerThan reports whether there is a value that was fetched less than
// limit ago. The caller holds mu.
func (c *fetchCache[T]) youngerThan(limit time.Duration) bool {
	return !c.fetchedAt.IsZero() && time.Since(c.fetchedAt) < limit
}

// valueOr is the kept value while it may still be used, and err after that.
// The caller holds mu.
func (c *fetchCache[T]) valueOr(err error) (T, error) {
	if c.youngerThan(c.maxStale) {
		return c.value, nil
	}
	var none T
	return none, err
}

// drop forgets the value and the last failure, so that the next get fetches.
func (c *fetchCache[T]) drop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	var none T
	c.value, c.fetchedAt, c.failure = none, time.Time{}, nil
}

// fetchCaches holds one process-wide fetchCache for each address.
type fetchCaches[T any] struct {
	maxAge   time.Duration
	maxStale time.Duration

	mu      sync.Mutex
	entries map[string]*fetchCache[T]
}

func (c *fetchCaches[T]) at(address string) *fetchCache[T] {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[address]
	if !ok {
		if c.entries == nil {
			c.entries = map[string]*fetchCache[T]{}
		}
		entry = &fetchCache[T]{maxAge: c.maxAge, maxStale: c.maxStale}
		c.entries[address] = entry
	}
	return entry
}
