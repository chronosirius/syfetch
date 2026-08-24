package proxy

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var (
	ErrServerShuttingDown         = errors.New("server is shutting down")
	ErrMaxConnectionsReached      = errors.New("maximum server connection limit reached")
	ErrMaxConnectionsPerIPReached = errors.New("maximum connections per IP reached")
)

// ConnectionType identifies the tunneling protocol used.
type ConnectionType string

const (
	ConnTypeWebSocket ConnectionType = "websocket"
	ConnTypeRaw       ConnectionType = "raw"
	ConnTypeConnect   ConnectionType = "connect"
)

// TrackedConn represents an active connection tracked for concurrency limits and shutdown.
type TrackedConn interface {
	ID() uint64
	ClientIP() string
	Target() string
	Type() ConnectionType
	StartTime() time.Time
	Close(reason string) error
}

// ConnectionTracker manages active connections across all proxy protocols.
type ConnectionTracker struct {
	mu             sync.RWMutex
	conns          map[uint64]TrackedConn
	ipCounts       map[string]int
	maxConnections int
	maxPerIP       int
	nextID         atomic.Uint64
	isShuttingDown atomic.Bool
	drainCh        chan struct{}
	drainOnce      sync.Once
}

// NewConnectionTracker creates a new ConnectionTracker.
func NewConnectionTracker(maxTotal, maxPerIP int) *ConnectionTracker {
	return &ConnectionTracker{
		conns:          make(map[uint64]TrackedConn),
		ipCounts:       make(map[string]int),
		maxConnections: maxTotal,
		maxPerIP:       maxPerIP,
		drainCh:        make(chan struct{}),
	}
}

// NextID generates a unique connection identifier.
func (t *ConnectionTracker) NextID() uint64 {
	return t.nextID.Add(1)
}

// Register adds a connection to the tracker, enforcing capacity limits.
func (t *ConnectionTracker) Register(c TrackedConn) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.isShuttingDown.Load() {
		return ErrServerShuttingDown
	}

	if t.maxConnections > 0 && len(t.conns) >= t.maxConnections {
		return ErrMaxConnectionsReached
	}

	ip := c.ClientIP()
	if t.maxPerIP > 0 && t.ipCounts[ip] >= t.maxPerIP {
		return ErrMaxConnectionsPerIPReached
	}

	t.conns[c.ID()] = c
	t.ipCounts[ip]++
	return nil
}

// Unregister removes a connection from tracking.
func (t *ConnectionTracker) Unregister(id uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if conn, exists := t.conns[id]; exists {
		delete(t.conns, id)
		ip := conn.ClientIP()
		t.ipCounts[ip]--
		if t.ipCounts[ip] <= 0 {
			delete(t.ipCounts, ip)
		}

		if len(t.conns) == 0 && t.isShuttingDown.Load() {
			t.drainOnce.Do(func() {
				close(t.drainCh)
			})
		}
	}
}

// TotalCount returns current total active connections.
func (t *ConnectionTracker) TotalCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.conns)
}

// CountByIP returns current active connections for a client IP.
func (t *ConnectionTracker) CountByIP(ip string) int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.ipCounts[ip]
}

// ActiveConnections returns a snapshot of currently tracked connections.
func (t *ConnectionTracker) ActiveConnections() []TrackedConn {
	t.mu.RLock()
	defer t.mu.RUnlock()
	list := make([]TrackedConn, 0, len(t.conns))
	for _, c := range t.conns {
		list = append(list, c)
	}
	return list
}

// Shutdown initiates graceful termination of all active connections and waits for drain.
func (t *ConnectionTracker) Shutdown(ctx context.Context) error {
	t.isShuttingDown.Store(true)

	active := t.ActiveConnections()
	if len(active) == 0 {
		return nil
	}

	for _, c := range active {
		go func(conn TrackedConn) {
			_ = conn.Close("Server shutting down")
		}(c)
	}

	select {
	case <-t.drainCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// wsTrackedConn tracks active WebSocket connections.
type wsTrackedConn struct {
	id        uint64
	clientIP  string
	target    string
	ws        *websocket.Conn
	startTime time.Time
	mu        sync.Mutex
	closed    bool
}

// NewWSTrackedConn creates a tracked WebSocket connection wrapper.
func NewWSTrackedConn(id uint64, ip, target string, ws *websocket.Conn) *wsTrackedConn {
	return &wsTrackedConn{
		id:        id,
		clientIP:  ip,
		target:    target,
		ws:        ws,
		startTime: time.Now(),
	}
}

func (c *wsTrackedConn) ID() uint64           { return c.id }
func (c *wsTrackedConn) ClientIP() string     { return c.clientIP }
func (c *wsTrackedConn) Target() string       { return c.target }
func (c *wsTrackedConn) Type() ConnectionType { return ConnTypeWebSocket }
func (c *wsTrackedConn) StartTime() time.Time { return c.startTime }

func (c *wsTrackedConn) Close(reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true

	if c.ws != nil {
		closeData := websocket.FormatCloseMessage(websocket.CloseGoingAway, reason)
		_ = c.ws.WriteControl(websocket.CloseMessage, closeData, time.Now().Add(2*time.Second))
		return c.ws.Close()
	}
	return nil
}

// rawTrackedConn tracks active raw TCP and CONNECT hijacked connections.
type rawTrackedConn struct {
	id           uint64
	clientIP     string
	target       string
	connType     ConnectionType
	clientConn   net.Conn
	upstreamConn net.Conn
	startTime    time.Time
	mu           sync.Mutex
	closed       bool
}

// NewRawTrackedConn creates a tracked raw socket connection wrapper.
func NewRawTrackedConn(id uint64, ip, target string, cType ConnectionType, client, upstream net.Conn) *rawTrackedConn {
	return &rawTrackedConn{
		id:           id,
		clientIP:     ip,
		target:       target,
		connType:     cType,
		clientConn:   client,
		upstreamConn: upstream,
		startTime:    time.Now(),
	}
}

func (c *rawTrackedConn) ID() uint64           { return c.id }
func (c *rawTrackedConn) ClientIP() string     { return c.clientIP }
func (c *rawTrackedConn) Target() string       { return c.target }
func (c *rawTrackedConn) Type() ConnectionType { return c.connType }
func (c *rawTrackedConn) StartTime() time.Time { return c.startTime }

func (c *rawTrackedConn) Close(reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true

	if c.clientConn != nil {
		_ = c.clientConn.SetDeadline(time.Now()) // Force-unblock pending reads/writes
		_ = c.clientConn.Close()
	}
	if c.upstreamConn != nil {
		_ = c.upstreamConn.SetDeadline(time.Now())
		_ = c.upstreamConn.Close()
	}
	return nil
}
