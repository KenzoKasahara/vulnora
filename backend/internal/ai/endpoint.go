package ai

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// ローカル LLM の接続先として許すホスト名。
// host.docker.internal は、アプリをコンテナで動かしてホストの Ollama に接続するときだけ許す（Issue #5 で合意）。
const hostDockerInternal = "host.docker.internal"

var loopbackHosts = map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true}

// DefaultLocalBaseURL は Ollama の OpenAI 互換 API の既定の URL。
func DefaultLocalBaseURL(inContainer bool) string {
	if inContainer {
		return "http://" + hostDockerInternal + ":11434/v1"
	}
	return "http://127.0.0.1:11434/v1"
}

// ValidateLocalBaseURL はローカル LLM の URL を検証し、問題があれば利用者向けの理由を返す。
func ValidateLocalBaseURL(raw string, inContainer bool) string {
	if raw == "" {
		return "URL を入力してください"
	}
	if len(raw) > 200 {
		return "URL は200文字以内にしてください"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "URL の形式が不正です"
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "URL は http:// か https:// で始めてください"
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "URL に認証情報、クエリ、フラグメントは含められません"
	}
	host := strings.ToLower(u.Hostname())
	if loopbackHosts[host] {
		return ""
	}
	if host == hostDockerInternal {
		if inContainer {
			return ""
		}
		return "host.docker.internal はアプリをコンテナで動かすときだけ使えます"
	}
	return "接続先は 127.0.0.1、localhost、::1 のいずれかにしてください（ローカル LLM だけに接続します）"
}

var errDisallowedAddr = errors.New("disallowed address")

// allowedLocalAddr は実際に接続するアドレスがローカル LLM として許されるかを返す。
// 名前解決の結果で外部に向けられないよう、URL の検証とは別に接続の直前にも確かめる。
func allowedLocalAddr(host string, ip netip.Addr, inContainer bool) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return true
	}
	// host.docker.internal は Docker のホスト側のアドレス（Docker Desktop は 192.168.65.254、Linux の host-gateway は 172.17.0.1 など）。
	return inContainer && strings.EqualFold(host, hostDockerInternal) && ip.IsPrivate()
}

// NewLocalClient はローカル LLM 用の HTTP クライアントを作る。
// 環境変数のプロキシは使わず（顧客コードがプロキシに流れないように）、リダイレクトにも従わない。
func NewLocalClient(inContainer bool) *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: localTimeout,
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		d := &net.Dialer{
			Timeout: 10 * time.Second,
			Control: func(_, address string, _ syscall.RawConn) error {
				ap, err := netip.ParseAddrPort(address)
				if err != nil || !allowedLocalAddr(host, ap.Addr(), inContainer) {
					return errDisallowedAddr
				}
				return nil
			},
		}
		return d.DialContext(ctx, network, addr)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   localTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
