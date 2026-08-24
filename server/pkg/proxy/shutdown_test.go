package proxy

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type mockTrackedConn struct {
	id        uint64
	ip        string
	target    string
	connType  ConnectionType
	startTime time.Time
	closed    atomic.Bool
}

func (m *mockTrackedConn) ID() uint64           { return m.id }
func (m *mockTrackedConn) ClientIP() string     { return m.ip }
func (m *mockTrackedConn) Target() string       { return m.target }
func (m *mockTrackedConn) Type() ConnectionType { return m.connType }
func (m *mockTrackedConn) StartTime() time.Time { return m.startTime }
func (m *mockTrackedConn) Close(reason string) error {
	m.closed.Store(true)
	return nil
}

func TestGracefulShutdownDraining(t *testing.T) {
	tracker := NewConnectionTracker(100, 10)

	mockConn := &mockTrackedConn{
		id:        tracker.NextID(),
		ip:        "127.0.0.1",
		target:    "example.com:443",
		connType:  ConnTypeWebSocket,
		startTime: time.Now(),
	}
	if err := tracker.Register(mockConn); err != nil {
		t.Fatalf("failed to register connection: %v", err)
	}

	if tracker.TotalCount() != 1 {
		t.Errorf("expected 1 tracked connection, got %d", tracker.TotalCount())
	}
	if tracker.CountByIP("127.0.0.1") != 1 {
		t.Errorf("expected IP count 1, got %d", tracker.CountByIP("127.0.0.1"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- tracker.Shutdown(ctx)
	}()

	// Wait until isShuttingDown is active
	for i := 0; i < 50; i++ {
		if tracker.isShuttingDown.Load() {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Verify new registrations are rejected during shutdown
	newConn := &mockTrackedConn{id: tracker.NextID(), ip: "127.0.0.1"}
	err := tracker.Register(newConn)
	if !errors.Is(err, ErrServerShuttingDown) {
		t.Fatalf("expected ErrServerShuttingDown, got %v", err)
	}

	// Simulate active connection finishing and unregistering
	tracker.Unregister(mockConn.ID())

	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("expected clean shutdown, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("shutdown timed out waiting for drain")
	}

	var wasClosed bool
	for i := 0; i < 50; i++ {
		if mockConn.closed.Load() {
			wasClosed = true
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !wasClosed {
		t.Errorf("expected mock connection to be closed by shutdown")
	}
}

func TestConnectionLimits(t *testing.T) {
	// Total limit: 2, Per-IP limit: 1
	tracker := NewConnectionTracker(2, 1)

	c1 := &mockTrackedConn{id: tracker.NextID(), ip: "192.0.2.1"}
	if err := tracker.Register(c1); err != nil {
		t.Fatalf("failed to register c1: %v", err)
	}

	// Same IP should fail per-IP limit
	c2 := &mockTrackedConn{id: tracker.NextID(), ip: "192.0.2.1"}
	if err := tracker.Register(c2); !errors.Is(err, ErrMaxConnectionsPerIPReached) {
		t.Fatalf("expected ErrMaxConnectionsPerIPReached, got %v", err)
	}

	// Different IP should succeed
	c3 := &mockTrackedConn{id: tracker.NextID(), ip: "192.0.2.2"}
	if err := tracker.Register(c3); err != nil {
		t.Fatalf("failed to register c3: %v", err)
	}

	// 3rd connection on different IP should fail total limit
	c4 := &mockTrackedConn{id: tracker.NextID(), ip: "192.0.2.3"}
	if err := tracker.Register(c4); !errors.Is(err, ErrMaxConnectionsReached) {
		t.Fatalf("expected ErrMaxConnectionsReached, got %v", err)
	}

	// Unregister c1 and verify new connection for 192.0.2.1 can now register
	tracker.Unregister(c1.ID())
	if err := tracker.Register(c2); err != nil {
		t.Fatalf("expected c2 to register after c1 unregistered, got %v", err)
	}
}
