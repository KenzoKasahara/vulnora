package server

import (
	"bufio"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"
)

// 本文を読む時間の上限（Issue #362）。実際の TCP の接続で、本文を少しずつ送る相手を試す。
const testBodyDeadline = 200 * time.Millisecond

// startDeadlineServer は、本番と同じ順（withRequestID の内側）で bodyReadDeadline を挟んだサーバーを立てる。
func startDeadlineServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	srv := httptest.NewServer(withRequestID(log, bodyReadDeadline(testBodyDeadline, h)))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// rawRequest は、ヘッダーと本文の最初の部分だけを送った接続を返す。
func rawRequest(t *testing.T, addr, method string, contentLength int, first string) net.Conn {
	t.Helper()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	req := method + " / HTTP/1.1\r\nHost: test\r\n"
	if contentLength >= 0 {
		req += "Content-Length: " + strconv.Itoa(contentLength) + "\r\n"
	}
	req += "\r\n" + first
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	return c
}

func readStatus(t *testing.T, c net.Conn) int {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("応答を読めない: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestBodyReadDeadline(t *testing.T) {
	t.Run("本文を送り終えない要求は、上限で読み込みが失敗する", func(t *testing.T) {
		got := make(chan error, 1)
		addr := startDeadlineServer(t, func(w http.ResponseWriter, r *http.Request) {
			_, err := io.ReadAll(r.Body)
			got <- err
		})
		rawRequest(t, addr, http.MethodPost, 10, "a")
		select {
		case err := <-got:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("読み込みの誤り = %v、時間切れを期待", err)
			}
		case <-time.After(10 * testBodyDeadline):
			t.Fatal("上限を過ぎても本文を待ち続けている")
		}
	})

	t.Run("本文を読み終えたら上限を外し、時間のかかる処理の ctx を取り消さない", func(t *testing.T) {
		got := make(chan error, 1)
		addr := startDeadlineServer(t, func(w http.ResponseWriter, r *http.Request) {
			if _, err := io.ReadAll(r.Body); err != nil {
				got <- err
				return
			}
			time.Sleep(3 * testBodyDeadline)
			got <- r.Context().Err()
			w.WriteHeader(http.StatusOK)
		})
		c := rawRequest(t, addr, http.MethodPost, 5, "hello")
		if code := readStatus(t, c); code != http.StatusOK {
			t.Fatalf("status = %d", code)
		}
		if err := <-got; err != nil {
			t.Fatalf("ctx が取り消された: %v", err)
		}
	})

	t.Run("本文の無い要求には上限を付けない", func(t *testing.T) {
		got := make(chan error, 1)
		addr := startDeadlineServer(t, func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(3 * testBodyDeadline)
			got <- r.Context().Err()
			w.WriteHeader(http.StatusOK)
		})
		c := rawRequest(t, addr, http.MethodGet, -1, "")
		if code := readStatus(t, c); code != http.StatusOK {
			t.Fatalf("status = %d", code)
		}
		if err := <-got; err != nil {
			t.Fatalf("ctx が取り消された: %v", err)
		}
	})

	t.Run("clearBodyReadDeadline のあとは、上限を過ぎても本文を読める", func(t *testing.T) {
		got := make(chan string, 1)
		addr := startDeadlineServer(t, func(w http.ResponseWriter, r *http.Request) {
			clearBodyReadDeadline(w)
			b, err := io.ReadAll(r.Body)
			if err != nil {
				got <- "err: " + err.Error()
				return
			}
			got <- string(b)
			w.WriteHeader(http.StatusOK)
		})
		c := rawRequest(t, addr, http.MethodPost, 5, "he")
		time.Sleep(3 * testBodyDeadline)
		if _, err := io.WriteString(c, "llo"); err != nil {
			t.Fatal(err)
		}
		if code := readStatus(t, c); code != http.StatusOK {
			t.Fatalf("status = %d", code)
		}
		if b := <-got; b != "hello" {
			t.Fatalf("本文 = %q", b)
		}
	})
}

// 本番と同じ s.Handler() の順で、ログインしていない相手が本文を送り終えない要求を試す（Issue #362）。
// 上限を付けられない包みが外側に入ると、ここで気付く。
func TestBodyReadDeadlineOnHandler(t *testing.T) {
	s := newTestServer(t)
	s.bodyTimeout = testBodyDeadline
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)

	for _, path := range []string{"/api/auth/login", "/api/projects/1/uploads"} {
		t.Run(path, func(t *testing.T) {
			c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			req := "POST " + path + " HTTP/1.1\r\nHost: " + testHost + "\r\nOrigin: " + testOrig +
				"\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"
			if _, err := io.WriteString(c, req); err != nil {
				t.Fatal(err)
			}
			// 応答（ログインは本文の誤り、アップロードはログインなし）のあと、接続が閉じられること。
			_ = c.SetReadDeadline(time.Now().Add(10 * testBodyDeadline))
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("応答を読めない: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode < 400 {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
				t.Fatalf("接続が閉じられていない: %v", err)
			}
		})
	}
}
