package events

import "testing"

func TestBus(t *testing.T) {
	b := New()
	u1 := b.Subscribe(1, 2)
	all := b.SubscribeAll(8)
	b.Publish(Event{Type: MessageAdded, UserID: 1, UID: 1}, Event{Type: MessageAdded, UserID: 2, UID: 9})
	if ev := <-u1.C; ev.UID != 1 {
		t.Fatalf("got %+v", ev)
	}
	if len(u1.C) != 0 {
		t.Fatal("user 1 received user 2's event")
	}
	if len(all.C) != 2 {
		t.Fatalf("all: got %d events", len(all.C))
	}
	// Overflow: buffer 2, publish 3, never block.
	b.Publish(Event{UserID: 1}, Event{UserID: 1}, Event{UserID: 1})
	if !u1.Overflowed() || u1.Overflowed() {
		t.Fatal("overflow marker should be set once then reset")
	}
	u1.Close()
	u1.Close()
	b.Publish(Event{UserID: 1}) // must not panic on closed subscription
	if _, ok := <-u1.C; ok {
		// drain buffered events until closed
		for range u1.C {
		}
	}
}
