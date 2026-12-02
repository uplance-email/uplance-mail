package books

import (
	"container/list"
	"sync"
	"time"
)

// Caches that keep the Stripe calls per page view and per daily check low.
const (
	resolvedMax = 5000            // charge/refund/dispute → product resolutions kept
	runningTTL  = 5 * time.Minute // the running month is read again after this
)

// lru is a bounded least-recently-used map of resolutions, safe for
// concurrent use.
type lru struct {
	mu    sync.Mutex
	max   int
	order *list.List // front = newest; values *lruItem
	items map[string]*list.Element
}

type lruItem struct {
	key string
	val resolution
}

func newLRU(max int) *lru {
	return &lru{max: max, order: list.New(), items: map[string]*list.Element{}}
}

func (c *lru) get(key string) (resolution, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return resolution{}, false
	}
	c.order.MoveToFront(el)
	return el.Value.(*lruItem).val, true
}

func (c *lru) put(key string, v resolution) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		el.Value.(*lruItem).val = v
		c.order.MoveToFront(el)
		return
	}
	c.items[key] = c.order.PushFront(&lruItem{key: key, val: v})
	for c.order.Len() > c.max {
		old := c.order.Back()
		c.order.Remove(old)
		delete(c.items, old.Value.(*lruItem).key)
	}
}

func (c *lru) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// flightGroup runs one read per key at a time; callers that arrive while it
// runs get its result (singleflight, without the dependency).
type flightGroup struct {
	mu    sync.Mutex
	calls map[string]*flightCall
}

type flightCall struct {
	done chan struct{}
	val  *monthData
	err  error
}

func (g *flightGroup) do(key string, fn func() (*monthData, error)) (*monthData, error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = map[string]*flightCall{}
	}
	if c, ok := g.calls[key]; ok {
		g.mu.Unlock()
		<-c.done
		return c.val, c.err
	}
	c := &flightCall{done: make(chan struct{})}
	g.calls[key] = c
	g.mu.Unlock()
	c.val, c.err = fn()
	close(c.done)
	g.mu.Lock()
	delete(g.calls, key)
	g.mu.Unlock()
	return c.val, c.err
}
