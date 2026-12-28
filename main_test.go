package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
}
