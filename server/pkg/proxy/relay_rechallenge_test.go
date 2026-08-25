package proxy

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// ============================================================================
// CHALLENGER 3: EMPIRICAL STRESS & HALF-CLOSE TEST SUITE
// ============================================================================

// 1. Zero-byte Upload with Immediate Half-Close -> Large Download
func TestChallenger_HalfClose_ZeroByteUpload_LargeDownload(t *testing.T) {
	const downloadSize = 256 * 1024 // 256 KB
	expectedData := make([]byte, downloadSize)
	_, _ = rand.Read(expectedData)

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		// Read until EOF (client should have sent 0 bytes before half-closing)
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if n != 0 || (err != io.EOF && err != nil) {
			t.Errorf("target expected immediate EOF with 0 bytes, got n=%d, err=%v", n, err)
		}

		// Small delay
		time.Sleep(20 * time.Millisecond)

		// Send full download payload
		_, _ = conn.Write(expectedData)
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen proxy: %v", err)
	}
	defer proxyListener.Close()

	go func() {
		clientConn, err := proxyListener.Accept()
		if err != nil {
			return
		}
		defer clientConn.Close()

		targetConn, err := net.Dial("tcp", targetListener.Addr().String())
		if err != nil {
			return
		}
		defer targetConn.Close()

		relayDuplex(clientConn, targetConn, 5*time.Second, 5*time.Second)
	}()

	clientConn, err := net.Dial("tcp", proxyListener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer clientConn.Close()

	// Client immediately half-closes without writing any payload
	tcpConn, ok := clientConn.(*net.TCPConn)
	if !ok {
		t.Fatalf("client is not *net.TCPConn")
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatalf("failed to CloseWrite: %v", err)
	}

	// Client reads full download
	received, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("failed to read response: %v", err)
	}

	if len(received) != downloadSize {
		t.Fatalf("data truncated: received %d bytes, expected %d bytes", len(received), downloadSize)
	}

	if !bytes.Equal(received, expectedData) {
		t.Fatalf("received byte content does not match expected payload")
	}
}

// 2. Large Upload (512 KB) -> Half-Close -> Delayed Large Download (512 KB)
func TestChallenger_HalfClose_LargeUpload_DelayedLargeDownload(t *testing.T) {
	const uploadSize = 512 * 1024   // 512 KB
	const downloadSize = 512 * 1024 // 512 KB

	uploadData := make([]byte, uploadSize)
	downloadData := make([]byte, downloadSize)
	_, _ = rand.Read(uploadData)
	_, _ = rand.Read(downloadData)

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	var targetReceived []byte
	var targetErr error
	targetDone := make(chan struct{})

	go func() {
		defer close(targetDone)
		conn, err := targetListener.Accept()
		if err != nil {
			targetErr = err
			return
		}
		defer conn.Close()

		// Read client's uploadData completely until EOF
		targetReceived, targetErr = io.ReadAll(conn)

		// Upstream simulates 100ms server processing delay after EOF
		time.Sleep(100 * time.Millisecond)

		// Send large response back
		_, _ = conn.Write(downloadData)
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen proxy: %v", err)
	}
	defer proxyListener.Close()

	go func() {
		cConn, err := proxyListener.Accept()
		if err != nil {
			return
		}
		defer cConn.Close()

		tConn, err := net.Dial("tcp", targetListener.Addr().String())
		if err != nil {
			return
		}
		defer tConn.Close()

		relayDuplex(cConn, tConn, 10*time.Second, 10*time.Second)
	}()

	clientConn, err := net.Dial("tcp", proxyListener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer clientConn.Close()

	// Client writes uploadData
	if _, err := clientConn.Write(uploadData); err != nil {
		t.Fatalf("failed to write upload: %v", err)
	}

	// Client half-closes
	tcpConn := clientConn.(*net.TCPConn)
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatalf("failed to CloseWrite: %v", err)
	}

	// Client reads full downloadData
	clientReceived, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("failed to read response: %v", err)
	}

	<-targetDone
	if targetErr != nil {
		t.Fatalf("target read error: %v", targetErr)
	}

	if len(targetReceived) != uploadSize {
		t.Fatalf("target received %d bytes, expected %d", len(targetReceived), uploadSize)
	}
	if !bytes.Equal(targetReceived, uploadData) {
		t.Fatalf("target received payload corrupted")
	}

	if len(clientReceived) != downloadSize {
		t.Fatalf("client received %d bytes, expected %d", len(clientReceived), downloadSize)
	}
	if !bytes.Equal(clientReceived, downloadData) {
		t.Fatalf("client received payload corrupted")
	}
}

// 3. Bidirectional Half-Close with Chunked Asymmetric Delays
func TestChallenger_HalfClose_Bidirectional_AsymmetricDelays(t *testing.T) {
	const c2tSize = 128 * 1024 // 128 KB
	const t2cSize = 256 * 1024 // 256 KB

	c2tData := make([]byte, c2tSize)
	t2cData := make([]byte, t2cSize)
	_, _ = rand.Read(c2tData)
	_, _ = rand.Read(t2cData)

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	var targetRecvBuf bytes.Buffer
	targetDone := make(chan struct{})

	go func() {
		defer close(targetDone)
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		tc := conn.(*net.TCPConn)
		var subWg sync.WaitGroup
		subWg.Add(2)

		// Target writer: writes 2KB chunks every 1ms, then CloseWrite
		go func() {
			defer subWg.Done()
			defer tc.CloseWrite()
			chunk := 2048
			for offset := 0; offset < t2cSize; offset += chunk {
				end := offset + chunk
				if end > t2cSize {
					end = t2cSize
				}
				_, _ = tc.Write(t2cData[offset:end])
				time.Sleep(1 * time.Millisecond)
			}
		}()

		// Target reader: reads until EOF
		go func() {
			defer subWg.Done()
			_, _ = io.Copy(&targetRecvBuf, tc)
		}()

		subWg.Wait()
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen proxy: %v", err)
	}
	defer proxyListener.Close()

	go func() {
		cConn, err := proxyListener.Accept()
		if err != nil {
			return
		}
		defer cConn.Close()

		tConn, err := net.Dial("tcp", targetListener.Addr().String())
		if err != nil {
			return
		}
		defer tConn.Close()

		relayDuplex(cConn, tConn, 10*time.Second, 10*time.Second)
	}()

	clientConn, err := net.Dial("tcp", proxyListener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer clientConn.Close()

	clientTc := clientConn.(*net.TCPConn)
	var clientRecvBuf bytes.Buffer
	var clientWg sync.WaitGroup
	clientWg.Add(2)

	// Client writer: writes 1KB chunks every 1ms, then CloseWrite
	go func() {
		defer clientWg.Done()
		defer clientTc.CloseWrite()
		chunk := 1024
		for offset := 0; offset < c2tSize; offset += chunk {
			end := offset + chunk
			if end > c2tSize {
				end = c2tSize
			}
			_, _ = clientTc.Write(c2tData[offset:end])
			time.Sleep(1 * time.Millisecond)
		}
	}()

	// Client reader: reads until EOF
	go func() {
		defer clientWg.Done()
		_, _ = io.Copy(&clientRecvBuf, clientTc)
	}()

	clientWg.Wait()
	<-targetDone

	if targetRecvBuf.Len() != c2tSize {
		t.Fatalf("target received %d bytes, expected %d", targetRecvBuf.Len(), c2tSize)
	}
	if !bytes.Equal(targetRecvBuf.Bytes(), c2tData) {
		t.Fatalf("target received corrupted data")
	}

	if clientRecvBuf.Len() != t2cSize {
		t.Fatalf("client received %d bytes, expected %d", clientRecvBuf.Len(), t2cSize)
	}
	if !bytes.Equal(clientRecvBuf.Bytes(), t2cData) {
		t.Fatalf("client received corrupted data")
	}
}

// 4. 50 Concurrent Streams executing Full Half-Close Cycles
func TestChallenger_HalfClose_Concurrent_50Streams(t *testing.T) {
	const numStreams = 50
	var wg sync.WaitGroup
	var successCount atomic.Int32

	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(streamIdx int) {
			defer wg.Done()

			dataLen := (64 + (streamIdx % 192)) * 1024 // 64KB to 256KB
			sendData := make([]byte, dataLen)
			respData := make([]byte, dataLen)
			_, _ = rand.Read(sendData)
			_, _ = rand.Read(respData)

			targetListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Errorf("stream %d listen failed: %v", streamIdx, err)
				return
			}
			defer targetListener.Close()

			go func() {
				conn, err := targetListener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()

				readBuf := make([]byte, 4096)
				for {
					_, err := conn.Read(readBuf)
					if err != nil {
						break
					}
				}
				time.Sleep(10 * time.Millisecond)
				_, _ = conn.Write(respData)
			}()

			proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Errorf("stream %d proxy listen failed: %v", streamIdx, err)
				return
			}
			defer proxyListener.Close()

			go func() {
				cConn, err := proxyListener.Accept()
				if err != nil {
					return
				}
				defer cConn.Close()

				tConn, err := net.Dial("tcp", targetListener.Addr().String())
				if err != nil {
					return
				}
				defer tConn.Close()

				relayDuplex(cConn, tConn, 10*time.Second, 10*time.Second)
			}()

			clientConn, err := net.Dial("tcp", proxyListener.Addr().String())
			if err != nil {
				t.Errorf("stream %d dial failed: %v", streamIdx, err)
				return
			}
			defer clientConn.Close()

			_, _ = clientConn.Write(sendData)
			_ = clientConn.(*net.TCPConn).CloseWrite()

			received, err := io.ReadAll(clientConn)
			if err != nil {
				t.Errorf("stream %d read failed: %v", streamIdx, err)
				return
			}

			if len(received) != dataLen {
				t.Errorf("stream %d truncated: got %d, expected %d", streamIdx, len(received), dataLen)
				return
			}
			if !bytes.Equal(received, respData) {
				t.Errorf("stream %d corrupted data", streamIdx)
				return
			}

			successCount.Add(1)
		}(i)
	}

	wg.Wait()
	if int(successCount.Load()) != numStreams {
		t.Fatalf("only %d of %d concurrent streams succeeded", successCount.Load(), numStreams)
	}
}

// 5. Raw Stream E2E Half-Close through ProxyServer HTTP Handler
func TestChallenger_RawStream_E2E_HalfClose_ThroughProxyServer(t *testing.T) {
	const respLen = 128 * 1024 // 128 KB
	respPayload := make([]byte, respLen)
	_, _ = rand.Read(respPayload)

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		// Read until EOF
		_, _ = io.ReadAll(conn)

		// Delay
		time.Sleep(30 * time.Millisecond)

		// Send full HTTP response payload
		_, _ = conn.Write(respPayload)
	}()

	proxySrv := NewProxyServer(ProxyServerConfig{
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowAllPorts:   true,
		},
		Tracker: NewConnectionTracker(100, 10),
	})
	ts := httptest.NewServer(proxySrv)
	defer ts.Close()

	// Connect TCP socket directly to proxy server
	rawConn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer rawConn.Close()

	// Initiate Raw stream
	reqStr := fmt.Sprintf("GET /raw?target=%s HTTP/1.1\r\nHost: %s\r\n\r\n", targetListener.Addr().String(), targetListener.Addr().String())
	if _, err := rawConn.Write([]byte(reqStr)); err != nil {
		t.Fatalf("failed to write GET /raw: %v", err)
	}

	reader := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("failed to establish raw tunnel: resp=%v, err=%v", resp, err)
	}

	// Send client request body and half-close
	if _, err := rawConn.Write([]byte("DATA_FROM_CLIENT")); err != nil {
		t.Fatalf("failed to write raw data: %v", err)
	}
	if err := rawConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("failed to CloseWrite: %v", err)
	}

	// Read full response
	received, err := io.ReadAll(rawConn)
	if err != nil {
		t.Fatalf("failed to read response payload: %v", err)
	}

	if len(received) != respLen {
		t.Fatalf("raw stream response truncated: got %d, expected %d", len(received), respLen)
	}
	if !bytes.Equal(received, respPayload) {
		t.Fatalf("raw stream response payload corrupted")
	}
}

// 6. CONNECT E2E Half-Close through ProxyServer HTTP Handler
func TestChallenger_CONNECT_E2E_HalfClose_ThroughProxyServer(t *testing.T) {
	const respLen = 128 * 1024 // 128 KB
	respPayload := make([]byte, respLen)
	_, _ = rand.Read(respPayload)

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		_, _ = io.ReadAll(conn)
		time.Sleep(30 * time.Millisecond)
		_, _ = conn.Write(respPayload)
	}()

	proxySrv := NewProxyServer(ProxyServerConfig{
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowAllPorts:   true,
		},
		Tracker: NewConnectionTracker(100, 10),
	})
	ts := httptest.NewServer(proxySrv)
	defer ts.Close()

	rawConn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer rawConn.Close()

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetListener.Addr().String(), targetListener.Addr().String())
	if _, err := rawConn.Write([]byte(connectReq)); err != nil {
		t.Fatalf("failed to write CONNECT: %v", err)
	}

	reader := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("failed to establish CONNECT tunnel: resp=%v, err=%v", resp, err)
	}

	if _, err := rawConn.Write([]byte("CONNECT_PAYLOAD")); err != nil {
		t.Fatalf("failed to write CONNECT payload: %v", err)
	}
	if err := rawConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("failed to CloseWrite: %v", err)
	}

	received, err := io.ReadAll(rawConn)
	if err != nil {
		t.Fatalf("failed to read CONNECT response payload: %v", err)
	}

	if len(received) != respLen {
		t.Fatalf("CONNECT response truncated: got %d, expected %d", len(received), respLen)
	}
	if !bytes.Equal(received, respPayload) {
		t.Fatalf("CONNECT response payload corrupted")
	}
}

// 7. Abrupt Client RST Unblocks Upstream Immediately without Idle Timeout Hang
func TestChallenger_AbruptClientAbort_UnblocksUpstream(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	upstreamUnblocked := make(chan time.Duration, 1)

	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		start := time.Now()
		buf := make([]byte, 1024)
		// Upstream read should block until client aborts
		_, _ = conn.Read(buf)
		upstreamUnblocked <- time.Since(start)
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen proxy: %v", err)
	}
	defer proxyListener.Close()

	go func() {
		cConn, err := proxyListener.Accept()
		if err != nil {
			return
		}
		defer cConn.Close()

		tConn, err := net.Dial("tcp", targetListener.Addr().String())
		if err != nil {
			return
		}
		defer tConn.Close()

		// Setting 30s idle timeout - if unblocking fails, this would hang for 30s
		relayDuplex(cConn, tConn, 30*time.Second, 10*time.Second)
	}()

	clientConn, err := net.Dial("tcp", proxyListener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}

	// Forcibly abort client connection with TCP RST (SetLinger(0))
	tcpClient := clientConn.(*net.TCPConn)
	_ = tcpClient.SetLinger(0)
	_ = tcpClient.Close()

	select {
	case elapsed := <-upstreamUnblocked:
		if elapsed > 3*time.Second {
			t.Fatalf("upstream unblock took too long: %v (expected < 3s, idle timeout was 30s)", elapsed)
		}
		t.Logf("Upstream successfully unblocked in %v after client RST", elapsed)
	case <-time.After(5 * time.Second):
		t.Fatalf("TEST FAILED: upstream hung on idle timeout instead of unblocking immediately upon client RST")
	}
}

// 8. Abrupt Upstream RST Unblocks Client Immediately without Idle Timeout Hang
func TestChallenger_AbruptUpstreamAbort_UnblocksClient(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		// Immediately send TCP RST
		tc := conn.(*net.TCPConn)
		_ = tc.SetLinger(0)
		_ = tc.Close()
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen proxy: %v", err)
	}
	defer proxyListener.Close()

	go func() {
		cConn, err := proxyListener.Accept()
		if err != nil {
			return
		}
		defer cConn.Close()

		tConn, err := net.Dial("tcp", targetListener.Addr().String())
		if err != nil {
			return
		}
		defer tConn.Close()

		// Setting 30s idle timeout
		relayDuplex(cConn, tConn, 30*time.Second, 10*time.Second)
	}()

	clientConn, err := net.Dial("tcp", proxyListener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer clientConn.Close()

	start := time.Now()
	buf := make([]byte, 1024)
	clientUnblocked := make(chan time.Duration, 1)

	go func() {
		_, _ = clientConn.Read(buf)
		clientUnblocked <- time.Since(start)
	}()

	select {
	case elapsed := <-clientUnblocked:
		if elapsed > 3*time.Second {
			t.Fatalf("client unblock took too long: %v (expected < 3s, idle timeout was 30s)", elapsed)
		}
		t.Logf("Client successfully unblocked in %v after upstream RST", elapsed)
	case <-time.After(5 * time.Second):
		t.Fatalf("TEST FAILED: client hung on idle timeout instead of unblocking immediately upon upstream RST")
	}
}

// 9. WebSocket High-Throughput (1 MB) with Intermittent Ping/Pong Control Frames
func TestChallenger_WebSocket_HighThroughput_WithControlFrames(t *testing.T) {
	const totalBytes = 1024 * 1024 // 1 MB
	testPayload := make([]byte, totalBytes)
	_, _ = rand.Read(testPayload)

	// Echo server
	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen echo: %v", err)
	}
	defer echoListener.Close()

	go func() {
		for {
			conn, err := echoListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	proxySrv := NewProxyServer(ProxyServerConfig{
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowAllPorts:   true,
		},
		Tracker: NewConnectionTracker(100, 10),
	})
	ts := httptest.NewServer(proxySrv)
	defer ts.Close()

	proxyURL, _ := url.Parse(ts.URL)
	wsURL := fmt.Sprintf("ws://%s/ws?target=%s", proxyURL.Host, echoListener.Addr().String())

	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("failed to dial ws: %v", err)
	}
	defer wsConn.Close()

	var receivedBuf bytes.Buffer
	var readWg sync.WaitGroup
	readWg.Add(1)

	// Reader goroutine
	go func() {
		defer readWg.Done()
		for {
			_, msg, err := wsConn.ReadMessage()
			if err != nil {
				break
			}
			receivedBuf.Write(msg)
			if receivedBuf.Len() >= totalBytes {
				break
			}
		}
	}()

	// Writer sends in 8KB chunks, periodically sending Ping frames
	chunkSize := 8192
	for offset := 0; offset < totalBytes; offset += chunkSize {
		end := offset + chunkSize
		if end > totalBytes {
			end = totalBytes
		}
		if err := wsConn.WriteMessage(websocket.BinaryMessage, testPayload[offset:end]); err != nil {
			t.Fatalf("failed to write ws message at offset %d: %v", offset, err)
		}
		if (offset/chunkSize)%8 == 0 {
			_ = wsConn.WriteControl(websocket.PingMessage, []byte("heartbeat"), time.Now().Add(2*time.Second))
		}
	}

	readWg.Wait()

	if receivedBuf.Len() != totalBytes {
		t.Fatalf("WS echo length mismatch: got %d, expected %d", receivedBuf.Len(), totalBytes)
	}
	if !bytes.Equal(receivedBuf.Bytes(), testPayload) {
		t.Fatalf("WS echoed bytes corrupted")
	}
}

// 10. Buffer Pool Heavy Churn & Zero Cross-Talk
func TestChallenger_BufferPool_HeavyChurn_ZeroCrossTalk(t *testing.T) {
	const numGoroutines = 30
	const iterations = 100

	var wg sync.WaitGroup
	for g := 0; g < numGoroutines; g++ {
		wg.Add(1)
		go func(gID int) {
			defer wg.Done()
			patternByte := byte(gID + 1)

			for it := 0; it < iterations; it++ {
				bufPtr := acquireBuffer()
				buf := *bufPtr

				if len(buf) != DefaultBufferSize {
					t.Errorf("goroutine %d: invalid buffer len %d", gID, len(buf))
				}

				// Fill buffer with goroutine unique pattern
				for i := 0; i < len(buf); i++ {
					buf[i] = patternByte
				}

				// Verify pattern immediately
				for i := 0; i < len(buf); i++ {
					if buf[i] != patternByte {
						t.Errorf("goroutine %d iteration %d: memory corruption detected at index %d", gID, it, i)
						break
					}
				}

				releaseBuffer(bufPtr)
			}
		}(g)
	}

	wg.Wait()
}
