package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func createTestKeys(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()

	// APNs ECDSA P-256 PKCS8 key
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDer, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	apnsPath := filepath.Join(dir, "apns.p8")
	if err := os.WriteFile(apnsPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDer}), 0600); err != nil {
		t.Fatal(err)
	}

	// FCM RSA PKCS8 key inside service account JSON
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDer, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	saBytes, _ := json.Marshal(map[string]string{
		"type":         "service_account",
		"project_id":   "test-project",
		"client_email": "fcm@test-project.iam.gserviceaccount.com",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDer})),
	})
	fcmPath := filepath.Join(dir, "fcm.json")
	if err := os.WriteFile(fcmPath, saBytes, 0600); err != nil {
		t.Fatal(err)
	}
	return apnsPath, fcmPath
}

func TestRelayEndToEndApnsAndFcm(t *testing.T) {
	apnsPath, fcmPath := createTestKeys(t)

	var lastApnsTopic, lastApnsPushType string
	apnsMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastApnsTopic = r.Header.Get("apns-topic")
		lastApnsPushType = r.Header.Get("apns-push-type")
		if strings.HasSuffix(r.URL.Path, strings.Repeat("b", 64)) {
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"reason":"Unregistered"}`))
			return
		}
		if !strings.HasPrefix(r.Header.Get("authorization"), "bearer ") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"reason":"InvalidProviderToken"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer apnsMock.Close()

	oauthMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"mock-google-token","expires_in":3600}`))
	}))
	defer oauthMock.Close()

	fcmMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("authorization") != "Bearer mock-google-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		msg := body["message"].(map[string]any)
		if msg["token"] == strings.Repeat("u", 40) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"projects/test-project/messages/1"}`))
	}))
	defer fcmMock.Close()

	cfg := Config{
		TrustCFHeaders:        true,
		ApnsKeyFile:           apnsPath,
		ApnsKeyID:             "TESTKEY123",
		ApnsTeamID:            "TESTTEAM12",
		ApnsBundleID:          "mhrgl.AiPBX.bid",
		ApnsEnv:               "production",
		ApnsHost:              apnsMock.URL,
		FcmServiceAccountFile: fcmPath,
		FcmProjectID:          "test-project",
		FcmAppID:              "1:123:android:abc",
		FcmAPIKey:             "AIzaTestKey",
		FcmSenderID:           "123",
		FcmTokenURL:           oauthMock.URL,
		FcmSendBase:           fcmMock.URL,
		RateIPPerMin:          100,
		RateIPBurst:           50,
		RateTokenPerMin:       30,
		RateTokenBurst:        10,
		RateGlobalPerMin:      1000,
		RateGlobalBurst:       100,
	}

	apnsClient, err := newApnsClient(cfg)
	if err != nil {
		t.Fatalf("newApnsClient: %v", err)
	}
	fcmClient, err := newFcmClient(cfg)
	if err != nil {
		t.Fatalf("newFcmClient: %v", err)
	}
	handler := newRelayServer(cfg, apnsClient, fcmClient).routes()

	// 1. /health
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"apns":true`) {
		t.Fatalf("/health failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. /v1/config exposes only public fields
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/config", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"project_id":"test-project"`) || strings.Contains(rec.Body.String(), "TESTKEY123") {
		t.Fatalf("/v1/config failed or leaked keyID: %d %s", rec.Code, rec.Body.String())
	}

	// 3. APNs VoIP push
	body, _ := json.Marshal(map[string]any{
		"platform": "apns",
		"voip":     true,
		"token":    strings.Repeat("a", 64),
		"payload":  map[string]any{"action": "incoming_call", "caller_id": "1001", "caller_name": "Alice"},
	})
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/push", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || lastApnsTopic != "mhrgl.AiPBX.bid.voip" || lastApnsPushType != "voip" {
		t.Fatalf("APNs VoIP failed: code=%d topic=%s type=%s body=%s", rec.Code, lastApnsTopic, lastApnsPushType, rec.Body.String())
	}

	// 4. APNs 410 Unregistered propagated cleanly
	body, _ = json.Marshal(map[string]any{
		"platform": "apns",
		"voip":     false,
		"token":    strings.Repeat("b", 64),
		"payload":  map[string]any{"action": "new_message", "title": "Hi", "body": "Test", "conversation_id": 42},
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/push", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"unregistered":true`) {
		t.Fatalf("APNs unregistered failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. FCM push success
	body, _ = json.Marshal(map[string]any{
		"platform": "fcm",
		"token":    strings.Repeat("f", 40),
		"payload":  map[string]any{"action": "incoming_call", "caller_id": "1002"},
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/push", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("FCM push failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 6. FCM UNREGISTERED propagated cleanly
	body, _ = json.Marshal(map[string]any{
		"platform": "fcm",
		"token":    strings.Repeat("u", 40),
		"payload":  map[string]any{"action": "test_push", "title": "Test"},
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/push", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"unregistered":true`) {
		t.Fatalf("FCM unregistered failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 7. Invalid APNs token rejected with 400 (SSRF / path traversal protection)
	body, _ = json.Marshal(map[string]any{
		"platform": "apns",
		"token":    "../etc/passwd",
		"payload":  map[string]any{"action": "test_push"},
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/push", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Invalid APNs token should be 400, got %d", rec.Code)
	}

	// 8. External inbox APNs payload uses EXTERNAL_MESSAGE category, thread-id, badge, and no collapse-id
	headers, rawBody, err := apnsClient.buildPayload(map[string]string{
		"action":             "new_message",
		"title":              "WhatsApp",
		"body":               "Jane: Hello",
		"badge":              "4",
		"conversation_id":    "77",
		"system_event":       "app_notice",
		"external_channel":   "whatsapp",
		"external_thread_id": "42",
	}, false)
	if err != nil {
		t.Fatalf("buildPayload external: %v", err)
	}
	if _, hasCollapse := headers["apns-collapse-id"]; hasCollapse {
		t.Fatalf("external inbox push should not set apns-collapse-id: %v", headers)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawBody, &parsed); err != nil {
		t.Fatalf("unmarshal apns body: %v", err)
	}
	aps := parsed["aps"].(map[string]any)
	if aps["category"] != "EXTERNAL_MESSAGE" || aps["thread-id"] != "ext_whatsapp_42" {
		t.Fatalf("unexpected external aps: %v", aps)
	}
	if aps["badge"] != float64(4) {
		t.Fatalf("expected aps.badge=4, got %v", aps["badge"])
	}
	if parsed["external_channel"] != "whatsapp" || parsed["external_thread_id"] != "42" {
		t.Fatalf("missing external deep-link keys: %v", parsed)
	}

	// 8b. Invalid / negative badge values are ignored; VoIP pushes never carry aps.badge
	_, badBadgeBody, err := apnsClient.buildPayload(map[string]string{
		"action": "new_message",
		"title":  "Hi",
		"body":   "Test",
		"badge":  "-2",
	}, false)
	if err != nil {
		t.Fatalf("buildPayload bad badge: %v", err)
	}
	var badParsed map[string]any
	_ = json.Unmarshal(badBadgeBody, &badParsed)
	if _, hasBadge := badParsed["aps"].(map[string]any)["badge"]; hasBadge {
		t.Fatalf("negative badge must be omitted from aps: %v", badParsed["aps"])
	}
	_, voipBadgeBody, err := apnsClient.buildPayload(map[string]string{
		"action": "incoming_call",
		"badge":  "5",
	}, true)
	if err != nil {
		t.Fatalf("buildPayload voip badge: %v", err)
	}
	var voipParsed map[string]any
	_ = json.Unmarshal(voipBadgeBody, &voipParsed)
	if len(voipParsed["aps"].(map[string]any)) != 0 {
		t.Fatalf("VoIP aps must stay empty even if badge is passed: %v", voipParsed["aps"])
	}

	// 9. UTF-8 rune-safe truncation never splits multi-byte characters
	trStr := strings.Repeat("şğüöçı🙂", 100)
	clipped := truncateUTF8Bytes(trStr, 15)
	if len(clipped) > 15 || !strings.HasPrefix(trStr, clipped) {
		t.Fatalf("truncateUTF8Bytes invalid clip: len=%d", len(clipped))
	}
	if !json.Valid([]byte(`"` + clipped + `"`)) {
		t.Fatalf("truncateUTF8Bytes produced invalid UTF-8 JSON")
	}
}

func TestRelayRateLimitHardening(t *testing.T) {
	apnsPath, fcmPath := createTestKeys(t)
	apnsMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer apnsMock.Close()

	cfg := Config{
		TrustCFHeaders:        true,
		ApnsKeyFile:           apnsPath,
		ApnsKeyID:             "TESTKEY123",
		ApnsTeamID:            "TESTTEAM99",
		ApnsBundleID:          "mhrgl.AiPBX.bid",
		ApnsEnv:               "production",
		ApnsHost:              apnsMock.URL,
		FcmServiceAccountFile: fcmPath,
		FcmProjectID:          "test-project",
		RateIPPerMin:          180,
		RateIPBurst:           60,
		RateTokenPerMin:       1,
		RateTokenBurst:        1,
		RateGlobalPerMin:      6000,
		RateGlobalBurst:       1000,
	}
	apnsClient, err := newApnsClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := newRelayServer(cfg, apnsClient, nil)
	handler := srv.routes()

	// Mixed-case APNs tokens for the same device must share a single tokenLimiter bucket.
	tokLower := strings.Repeat("a", 64)
	tokUpper := strings.Repeat("A", 64)
	for i, tok := range []string{tokLower, tokUpper} {
		body, _ := json.Marshal(map[string]any{
			"platform": "apns",
			"token":    tok,
			"payload":  map[string]any{"action": "test_push", "title": "Test"},
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/push", bytes.NewReader(body))
		req.RemoteAddr = "127.0.0.1:12345"
		handler.ServeHTTP(rec, req)
		if i == 0 && rec.Code != http.StatusOK {
			t.Fatalf("first push expected 200, got %d", rec.Code)
		}
		if i == 1 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("uppercase variant of same APNs token must hit 429, got %d", rec.Code)
		}
	}

	// Direct origin hit with spoofed CF-Connecting-IP must ignore CF-Connecting-IP.
	spoofReq := httptest.NewRequest(http.MethodPost, "/v1/push", nil)
	spoofReq.RemoteAddr = "127.0.0.1:44321"
	spoofReq.Header.Set("X-Real-IP", "203.0.113.55")
	spoofReq.Header.Set("CF-Connecting-IP", "198.51.100.99")
	if got := srv.clientIP(spoofReq); got != "203.0.113.55" {
		t.Fatalf("spoofed CF-Connecting-IP must be ignored, got %q", got)
	}

	// Request arriving from a real Cloudflare edge IP must honor CF-Connecting-IP.
	cfReq := httptest.NewRequest(http.MethodPost, "/v1/push", nil)
	cfReq.RemoteAddr = "127.0.0.1:44322"
	cfReq.Header.Set("X-Real-IP", "173.245.48.10")
	cfReq.Header.Set("CF-Connecting-IP", "198.51.100.77")
	if got := srv.clientIP(cfReq); got != "198.51.100.77" {
		t.Fatalf("Cloudflare edge X-Real-IP should honor CF-Connecting-IP, got %q", got)
	}

	// Without X-Real-IP, spoofed multi-hop X-Forwarded-For must use the rightmost non-empty IP.
	xffReq := httptest.NewRequest(http.MethodPost, "/v1/push", nil)
	xffReq.RemoteAddr = "127.0.0.1:44323"
	xffReq.Header.Set("X-Forwarded-For", "198.51.100.1, 192.0.2.2, 203.0.113.42, ")
	if got := srv.clientIP(xffReq); got != "203.0.113.42" {
		t.Fatalf("X-Forwarded-For must pick rightmost non-empty IP, got %q", got)
	}

	// Multiple X-Forwarded-For header lines must also resolve the rightmost non-empty entry.
	xffMultiReq := httptest.NewRequest(http.MethodPost, "/v1/push", nil)
	xffMultiReq.RemoteAddr = "127.0.0.1:44324"
	xffMultiReq.Header.Add("X-Forwarded-For", "198.51.100.1")
	xffMultiReq.Header.Add("X-Forwarded-For", "203.0.113.88")
	if got := srv.clientIP(xffMultiReq); got != "203.0.113.88" {
		t.Fatalf("multi-header X-Forwarded-For must pick rightmost IP, got %q", got)
	}

	// Malformed rightmost X-Forwarded-For hop must not fall back to a spoofed leftmost IP.
	xffBadReq := httptest.NewRequest(http.MethodPost, "/v1/push", nil)
	xffBadReq.RemoteAddr = "127.0.0.1:44325"
	xffBadReq.Header.Set("X-Forwarded-For", "198.51.100.1, not-an-ip")
	if got := srv.clientIP(xffBadReq); got != "127.0.0.1" {
		t.Fatalf("malformed rightmost X-Forwarded-For must fall back to RemoteAddr host, got %q", got)
	}
}

func TestFcmOAuth401ConcurrentRefreshDedup(t *testing.T) {
	_, fcmPath := createTestKeys(t)

	const workers = 8
	var oauthCalls atomic.Int32
	oauthMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := oauthCalls.Add(1)
		if n == 2 {
			// Hold the first 401-triggered refresh briefly so sibling goroutines contend on refreshMu.
			time.Sleep(30 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","expires_in":3600}`, n)
	}))
	defer oauthMock.Close()

	var revoked atomic.Bool
	var seen401 atomic.Int32
	allSaw401 := make(chan struct{})
	var closeOnce sync.Once

	fcmMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("authorization")
		if auth == "Bearer tok-1" && revoked.Load() {
			if seen401.Add(1) == workers {
				closeOnce.Do(func() { close(allSaw401) })
			}
			select {
			case <-allSaw401:
			case <-time.After(3 * time.Second):
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"status":"UNAUTHENTICATED"}}`))
			return
		}
		if auth == "Bearer tok-1" || auth == "Bearer tok-2" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"projects/test-project/messages/ok"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer fcmMock.Close()

	cfg := Config{
		FcmServiceAccountFile: fcmPath,
		FcmProjectID:          "test-project",
		FcmTokenURL:           oauthMock.URL,
		FcmSendBase:           fcmMock.URL,
	}
	fcmClient, err := newFcmClient(cfg)
	if err != nil {
		t.Fatalf("newFcmClient: %v", err)
	}

	tok := strings.Repeat("f", 40)
	payload := map[string]string{"action": "incoming_call", "caller_id": "1001"}

	// Prime the token cache with tok-1.
	res := fcmClient.Send(context.Background(), tok, payload)
	if !res.Success {
		t.Fatalf("initial Send failed: %+v", res)
	}
	if got := oauthCalls.Load(); got != 1 {
		t.Fatalf("expected 1 initial OAuth call, got %d", got)
	}

	// Revoke tok-1 and trigger concurrent 401 responses across all workers.
	revoked.Store(true)
	var wg sync.WaitGroup
	results := make([]PushResult, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = fcmClient.Send(context.Background(), tok, payload)
		}(i)
	}
	wg.Wait()

	for i, r := range results {
		if !r.Success {
			t.Fatalf("worker %d Send failed after 401 refresh: %+v", i, r)
		}
	}
	if got := oauthCalls.Load(); got != 2 {
		t.Fatalf("expected exactly 2 total OAuth calls (1 initial + 1 deduplicated refresh), got %d", got)
	}
}
