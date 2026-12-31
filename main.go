package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	serviceVersion = "1.0.0"

	maxRequestBodyBytes = 16384
	maxPayloadKeys      = 24
	maxPayloadValueLen  = 512
	maxBodyValueLen     = 1024
	maxSerializedBytes  = 3800

	apnsHostProduction = "https://api.push.apple.com"
	apnsHostSandbox    = "https://api.sandbox.push.apple.com"
	apnsJwtTTL         = 40 * time.Minute

	fcmTokenURLDefault = "https://oauth2.googleapis.com/token"
	fcmSendBaseDefault = "https://fcm.googleapis.com/v1/projects"
	fcmScope           = "https://www.googleapis.com/auth/firebase.messaging"
)

var (
	reApnsToken  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	reFcmToken   = regexp.MustCompile(`^[A-Za-z0-9_:\-\.]{32,512}$`)
	rePayloadKey = regexp.MustCompile(`^[a-zA-Z0-9_]{1,40}$`)
	reAction     = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,40}$`)
	reApnsThread = regexp.MustCompile(`[^a-zA-Z0-9._:-]`)
)

func sanitizeApnsThreadPart(s string) string {
	return reApnsThread.ReplaceAllString(s, "_")
}

// truncateUTF8Bytes clips s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

// Config holds relay runtime settings loaded from environment variables.
type Config struct {
	ListenAddr     string
	TrustCFHeaders bool

	ApnsKeyFile  string
	ApnsKeyID    string
	ApnsTeamID   string
	ApnsBundleID string
	ApnsEnv      string
	ApnsHost     string // optional override for tests

	FcmServiceAccountFile string
	FcmProjectID          string
	FcmAppID              string
	FcmAPIKey             string
	FcmSenderID           string
	FcmTokenURL           string // optional override for tests
	FcmSendBase           string // optional override for tests

	RateIPPerMin     float64
	RateIPBurst      float64
	RateTokenPerMin  float64
	RateTokenBurst   float64
	RateGlobalPerMin float64
	RateGlobalBurst  float64
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envFloat(key string, def float64) float64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return def
	}
	return f
}

func loadConfigFromEnv() Config {
	env := strings.ToLower(envOr("APNS_ENV", "production"))
	if env != "sandbox" {
		env = "production"
	}
	apnsHost := apnsHostProduction
	if env == "sandbox" {
		apnsHost = apnsHostSandbox
	}
	if override := strings.TrimSpace(os.Getenv("APNS_HOST")); override != "" {
		apnsHost = strings.TrimRight(override, "/")
	}

	return Config{
		ListenAddr:            envOr("LISTEN_ADDR", "127.0.0.1:8787"),
		TrustCFHeaders:        envOr("TRUST_CF_HEADERS", "1") == "1",
		ApnsKeyFile:           strings.TrimSpace(os.Getenv("APNS_KEY_FILE")),
		ApnsKeyID:             strings.ToUpper(strings.TrimSpace(os.Getenv("APNS_KEY_ID"))),
		ApnsTeamID:            strings.ToUpper(strings.TrimSpace(os.Getenv("APNS_TEAM_ID"))),
		ApnsBundleID:          envOr("APNS_BUNDLE_ID", "mhrgl.AiPBX.bid"),
		ApnsEnv:               env,
		ApnsHost:              apnsHost,
		FcmServiceAccountFile: strings.TrimSpace(os.Getenv("FCM_SERVICE_ACCOUNT_FILE")),
		FcmProjectID:          strings.TrimSpace(os.Getenv("FCM_PROJECT_ID")),
		FcmAppID:              strings.TrimSpace(os.Getenv("FCM_APP_ID")),
		FcmAPIKey:             strings.TrimSpace(os.Getenv("FCM_API_KEY")),
		FcmSenderID:           strings.TrimSpace(os.Getenv("FCM_SENDER_ID")),
		FcmTokenURL:           envOr("FCM_TOKEN_URL", fcmTokenURLDefault),
		FcmSendBase:           strings.TrimRight(envOr("FCM_SEND_BASE", fcmSendBaseDefault), "/"),
		RateIPPerMin:          envFloat("RL_IP_PER_MIN", 180),
		RateIPBurst:           envFloat("RL_IP_BURST", 60),
		RateTokenPerMin:       envFloat("RL_TOKEN_PER_MIN", 40),
		RateTokenBurst:        envFloat("RL_TOKEN_BURST", 15),
		RateGlobalPerMin:      envFloat("RL_GLOBAL_PER_MIN", 6000),
		RateGlobalBurst:       envFloat("RL_GLOBAL_BURST", 500),
	}
}

// --- Stateless in-memory token-bucket rate limiter ---

type bucket struct {
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	buckets map[string]*bucket
	maxKeys int
}

func newRateLimiter(perMin, burst float64, maxKeys int) *rateLimiter {
	if maxKeys <= 0 {
		maxKeys = 50000
	}
	return &rateLimiter{
		rate:    perMin / 60.0,
		burst:   burst,
		buckets: make(map[string]*bucket),
		maxKeys: maxKeys,
	}
}

func (rl *rateLimiter) Allow(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, ok := rl.buckets[key]
	if !ok {
		if len(rl.buckets) >= rl.maxKeys {
			rl.evictLocked(now)
		}
		b = &bucket{tokens: rl.burst, lastRef: now, lastSeen: now}
		rl.buckets[key] = b
	} else {
		elapsed := now.Sub(b.lastRef).Seconds()
		if elapsed > 0 {
			b.tokens = math.Min(rl.burst, b.tokens+elapsed*rl.rate)
			b.lastRef = now
		}
		b.lastSeen = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (rl *rateLimiter) evictLocked(now time.Time) {
	cutoff := now.Add(-10 * time.Minute)
	for k, b := range rl.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(rl.buckets, k)
		}
	}
	// If still over capacity under high-cardinality attack, drop arbitrary entries.
	for k := range rl.buckets {
		if len(rl.buckets) < rl.maxKeys*3/4 {
			break
		}
		delete(rl.buckets, k)
	}
}

// --- APNs HTTP/2 client ---

type ApnsClient struct {
	key        *ecdsa.PrivateKey
	keyID      string
	teamID     string
	bundleID   string
	env        string
	host       string
	httpClient *http.Client

	mu       sync.Mutex
	jwtToken string
	jwtTime  time.Time
}

func newApnsClient(cfg Config) (*ApnsClient, error) {
	if cfg.ApnsKeyFile == "" || cfg.ApnsKeyID == "" || cfg.ApnsTeamID == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(cfg.ApnsKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read APNs key: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("APNs key file is not valid PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if ec, err2 := x509.ParseECPrivateKey(block.Bytes); err2 == nil {
			parsed = ec
		} else {
			return nil, fmt.Errorf("parse APNs key: %w", err)
		}
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("APNs key is not an ECDSA key")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ForceAttemptHTTP2 = true
	transport.MaxIdleConns = 64
	transport.MaxIdleConnsPerHost = 32
	transport.IdleConnTimeout = 5 * time.Minute
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}

	return &ApnsClient{
		key:      ecKey,
		keyID:    cfg.ApnsKeyID,
		teamID:   cfg.ApnsTeamID,
		bundleID: cfg.ApnsBundleID,
		env:      cfg.ApnsEnv,
		host:     cfg.ApnsHost,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Second,
		},
	}, nil
}

func signES256JWT(key *ecdsa.PrivateKey, keyID, teamID string, issuedAt time.Time) (string, error) {
	headerJSON, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": keyID})
	claimsJSON, _ := json.Marshal(map[string]any{"iss": teamID, "iat": issuedAt.Unix()})
	input := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)

	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	if len(rBytes) > 32 || len(sBytes) > 32 {
		return "", errors.New("ECDSA signature width exceeds P-256")
	}
	copy(sig[32-len(rBytes):32], rBytes)
	copy(sig[64-len(sBytes):64], sBytes)
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (c *ApnsClient) getJWT(forceRefresh bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !forceRefresh && c.jwtToken != "" && time.Since(c.jwtTime) < apnsJwtTTL {
		return c.jwtToken, nil
	}
	now := time.Now()
	tok, err := signES256JWT(c.key, c.keyID, c.teamID, now)
	if err != nil {
		return "", err
	}
	c.jwtToken = tok
	c.jwtTime = now
	return tok, nil
}

func (c *ApnsClient) buildPayload(payload map[string]string, voip bool) (map[string]string, []byte, error) {
	action := payload["action"]
	if action == "" {
		action = "incoming_call"
	}

	out := make(map[string]any, len(payload)+3)
	for k, v := range payload {
		if k == "aps" {
			continue
		}
		out[k] = v
	}
	out["action"] = action
	if _, ok := out["timestamp"]; !ok {
		out["timestamp"] = strconv.FormatInt(time.Now().Unix(), 10)
	}

	headers := map[string]string{
		"apns-push-type": "alert",
		"apns-priority":  "10",
		"apns-topic":     c.bundleID,
	}
	if voip {
		headers["apns-topic"] = c.bundleID + ".voip"
		headers["apns-push-type"] = "voip"
		headers["apns-expiration"] = strconv.FormatInt(time.Now().Unix()+30, 10)
		out["aps"] = map[string]any{}
	} else {
		title := payload["title"]
		body := payload["body"]
		aps := map[string]any{"sound": "default"}

		if action == "incoming_call" {
			caller := strings.TrimSpace(payload["caller_name"])
			if caller == "" {
				caller = payload["caller_id"]
			}
			if title == "" {
				title = "Incoming call"
			}
			if body == "" {
				body = caller
			}
			headers["apns-expiration"] = strconv.FormatInt(time.Now().Unix()+30, 10)
		}
		aps["alert"] = map[string]string{"title": title, "body": body}
		if badgeStr := strings.TrimSpace(payload["badge"]); badgeStr != "" {
			if badge, err := strconv.Atoi(badgeStr); err == nil && badge >= 0 && badge <= 99999 {
				aps["badge"] = badge
			}
		}

		extChannel := strings.TrimSpace(payload["external_channel"])
		extThreadID := strings.TrimSpace(payload["external_thread_id"])
		if action == "external_message" {
			if extChannel == "" {
				extChannel = strings.TrimSpace(payload["channel"])
			}
			if extThreadID == "" {
				extThreadID = strings.TrimSpace(payload["thread_id"])
			}
		}
		systemEvent := strings.TrimSpace(payload["system_event"])

		convID := 0
		if convIDStr := payload["conversation_id"]; convIDStr != "" {
			if parsed, err := strconv.Atoi(convIDStr); err == nil && parsed > 0 {
				convID = parsed
			}
		}

		if extChannel != "" && extThreadID != "" {
			aps["category"] = "EXTERNAL_MESSAGE"
			aps["thread-id"] = "ext_" + sanitizeApnsThreadPart(extChannel+"_"+extThreadID)
			out["external_channel"] = extChannel
			out["external_thread_id"] = extThreadID
			if convID > 0 {
				out["conversation_id"] = convID
			}
			out["chat_title"] = title
		} else if convID > 0 {
			if systemEvent != "app_notice" {
				aps["category"] = "CHAT_MESSAGE"
			}
			aps["thread-id"] = "conv_" + strconv.Itoa(convID)
			headers["apns-collapse-id"] = "chat_" + strconv.Itoa(convID)
			out["conversation_id"] = convID
			out["chat_title"] = title
		}
		out["aps"] = aps
	}

	bodyBytes, err := json.Marshal(out)
	if err != nil {
		return nil, nil, err
	}
	if len(bodyBytes) > maxSerializedBytes {
		return nil, nil, errors.New("serialized APNs payload too large")
	}
	return headers, bodyBytes, nil
}

type PushResult struct {
	Success      bool   `json:"success"`
	Platform     string `json:"platform"`
	Message      string `json:"message,omitempty"`
	Error        string `json:"error,omitempty"`
	Unregistered bool   `json:"unregistered,omitempty"`
	StatusCode   int    `json:"-"`
}

func (c *ApnsClient) Send(ctx context.Context, token string, payload map[string]string, voip bool) PushResult {
	headers, bodyBytes, err := c.buildPayload(payload, voip)
	if err != nil {
		return PushResult{Success: false, Platform: "apns", Error: "INVALID_PAYLOAD", Message: err.Error(), StatusCode: http.StatusBadRequest}
	}

	cleanToken := strings.ToLower(token)
	for attempt := 0; attempt < 2; attempt++ {
		jwtTok, err := c.getJWT(attempt > 0)
		if err != nil {
			return PushResult{Success: false, Platform: "apns", Error: "JWT_FAILED", Message: "APNs token signing failed", StatusCode: http.StatusBadGateway}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.host+"/3/device/"+cleanToken, bytes.NewReader(bodyBytes))
		if err != nil {
			return PushResult{Success: false, Platform: "apns", Error: "REQUEST_ERROR", Message: "Failed to build APNs request", StatusCode: http.StatusBadGateway}
		}
		req.Header.Set("authorization", "bearer "+jwtTok)
		req.Header.Set("content-type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return PushResult{Success: false, Platform: "apns", Error: "NETWORK_ERROR", Message: "APNs upstream network error", StatusCode: http.StatusBadGateway}
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			return PushResult{Success: true, Platform: "apns", Message: "APNs message delivered successfully.", StatusCode: http.StatusOK}
		}

		var errJSON struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(respBody, &errJSON)
		reason := errJSON.Reason
		if reason == "" {
			reason = fmt.Sprintf("HTTP_%d", resp.StatusCode)
		}

		if attempt == 0 && (reason == "ExpiredProviderToken" || reason == "InvalidProviderToken") {
			continue
		}

		unreg := resp.StatusCode == http.StatusGone || reason == "Unregistered"
		return PushResult{
			Success:      false,
			Platform:     "apns",
			Error:        reason,
			Unregistered: unreg,
			Message:      fmt.Sprintf("APNs error [%s]", reason),
			StatusCode:   http.StatusBadGateway,
		}
	}
	return PushResult{Success: false, Platform: "apns", Error: "UNKNOWN", Message: "APNs delivery failed", StatusCode: http.StatusBadGateway}
}

// --- FCM HTTP v1 client ---

type serviceAccountFile struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	ProjectID   string `json:"project_id"`
	TokenURI    string `json:"token_uri"`
}

type FcmClient struct {
	key         *rsa.PrivateKey
	clientEmail string
	projectID   string
	appID       string
	apiKey      string
	senderID    string
	tokenURL    string
	sendBase    string
	httpClient  *http.Client

	mu          sync.Mutex
	refreshMu   sync.Mutex
	accessToken string
	tokenExpiry time.Time
	tokenEpoch  uint64
}

func newFcmClient(cfg Config) (*FcmClient, error) {
	if cfg.FcmServiceAccountFile == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(cfg.FcmServiceAccountFile)
	if err != nil {
		return nil, fmt.Errorf("read FCM service account: %w", err)
	}
	var sa serviceAccountFile
	if err := json.Unmarshal(raw, &sa); err != nil {
		return nil, fmt.Errorf("parse FCM service account JSON: %w", err)
	}
	if sa.ClientEmail == "" || sa.PrivateKey == "" {
		return nil, errors.New("FCM service account missing client_email or private_key")
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil {
		return nil, errors.New("FCM private_key is not valid PEM")
	}
	var rsaKey *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		var ok bool
		rsaKey, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("FCM private_key is not RSA")
		}
	} else if parsed1, err2 := x509.ParsePKCS1PrivateKey(block.Bytes); err2 == nil {
		rsaKey = parsed1
	} else {
		return nil, fmt.Errorf("parse FCM RSA private_key: %w", err)
	}

	projectID := cfg.FcmProjectID
	if projectID == "" {
		projectID = strings.TrimSpace(sa.ProjectID)
	}
	if projectID == "" {
		return nil, errors.New("FCM project_id missing")
	}

	tokenURL := cfg.FcmTokenURL
	if tokenURL == fcmTokenURLDefault && strings.HasPrefix(sa.TokenURI, "https://") {
		tokenURL = sa.TokenURI
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ForceAttemptHTTP2 = true
	transport.MaxIdleConns = 64
	transport.MaxIdleConnsPerHost = 32
	transport.IdleConnTimeout = 5 * time.Minute
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}

	return &FcmClient{
		key:         rsaKey,
		clientEmail: sa.ClientEmail,
		projectID:   projectID,
		appID:       cfg.FcmAppID,
		apiKey:      cfg.FcmAPIKey,
		senderID:    cfg.FcmSenderID,
		tokenURL:    tokenURL,
		sendBase:    cfg.FcmSendBase,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Second,
		},
	}, nil
}

func signRS256JWT(key *rsa.PrivateKey, clientEmail, tokenURL string, now time.Time) (string, error) {
	headerJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claimsJSON, _ := json.Marshal(map[string]any{
		"iss":   clientEmail,
		"scope": fcmScope,
		"aud":   tokenURL,
		"iat":   now.Unix(),
		"exp":   now.Add(1 * time.Hour).Unix(),
	})
	input := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (c *FcmClient) getAccessToken(ctx context.Context, failedEpoch uint64) (string, uint64, error) {
	c.mu.Lock()
	if c.accessToken != "" && c.tokenEpoch > failedEpoch && time.Now().Add(5*time.Minute).Before(c.tokenExpiry) {
		tok, epoch := c.accessToken, c.tokenEpoch
		c.mu.Unlock()
		return tok, epoch, nil
	}
	c.mu.Unlock()

	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	c.mu.Lock()
	if c.accessToken != "" && c.tokenEpoch > failedEpoch && time.Now().Add(5*time.Minute).Before(c.tokenExpiry) {
		tok, epoch := c.accessToken, c.tokenEpoch
		c.mu.Unlock()
		return tok, epoch, nil
	}
	c.mu.Unlock()

	assertion, err := signRS256JWT(c.key, c.clientEmail, c.tokenURL, time.Now())
	if err != nil {
		return "", 0, err
	}

	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", assertion)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("oauth token endpoint HTTP %d", resp.StatusCode)
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokResp); err != nil || tokResp.AccessToken == "" {
		return "", 0, errors.New("invalid oauth token response")
	}
	ttl := time.Duration(tokResp.ExpiresIn) * time.Second
	if ttl < 2*time.Minute {
		ttl = 55 * time.Minute
	}

	c.mu.Lock()
	c.accessToken = tokResp.AccessToken
	c.tokenExpiry = time.Now().Add(ttl)
	c.tokenEpoch++
	epoch := c.tokenEpoch
	c.mu.Unlock()
	return tokResp.AccessToken, epoch, nil
}

func (c *FcmClient) Send(ctx context.Context, token string, payload map[string]string) PushResult {
	data := make(map[string]string, len(payload)+4)
	data["action"] = "incoming_call"
	data["caller_id"] = ""
	data["caller_name"] = ""
	data["timestamp"] = strconv.FormatInt(time.Now().Unix(), 10)
	for k, v := range payload {
		data[k] = v
	}

	msgBody := map[string]any{
		"message": map[string]any{
			"token": token,
			"data":  data,
			"android": map[string]any{
				"priority":       "HIGH",
				"direct_boot_ok": true,
			},
		},
	}
	bodyBytes, err := json.Marshal(msgBody)
	if err != nil || len(bodyBytes) > maxSerializedBytes {
		return PushResult{Success: false, Platform: "fcm", Error: "INVALID_PAYLOAD", Message: "FCM payload too large or invalid", StatusCode: http.StatusBadRequest}
	}

	endpoint := fmt.Sprintf("%s/%s/messages:send", c.sendBase, c.projectID)
	var failedEpoch uint64
	for attempt := 0; attempt < 2; attempt++ {
		accessTok, tokEpoch, err := c.getAccessToken(ctx, failedEpoch)
		if err != nil {
			return PushResult{Success: false, Platform: "fcm", Error: "OAUTH_FAILED", Message: "FCM OAuth failed", StatusCode: http.StatusBadGateway}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return PushResult{Success: false, Platform: "fcm", Error: "REQUEST_ERROR", Message: "Failed to build FCM request", StatusCode: http.StatusBadGateway}
		}
		req.Header.Set("authorization", "Bearer "+accessTok)
		req.Header.Set("content-type", "application/json; charset=UTF-8")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return PushResult{Success: false, Platform: "fcm", Error: "NETWORK_ERROR", Message: "FCM upstream network error", StatusCode: http.StatusBadGateway}
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			return PushResult{Success: true, Platform: "fcm", Message: "FCM message delivered successfully.", StatusCode: http.StatusOK}
		}
		if attempt == 0 && resp.StatusCode == http.StatusUnauthorized {
			failedEpoch = tokEpoch
			continue
		}

		errCode := extractFcmErrorCode(respBody, resp.StatusCode)
		unreg := resp.StatusCode == http.StatusNotFound || errCode == "UNREGISTERED"
		return PushResult{
			Success:      false,
			Platform:     "fcm",
			Error:        errCode,
			Unregistered: unreg,
			Message:      fmt.Sprintf("FCM error [%s]", errCode),
			StatusCode:   http.StatusBadGateway,
		}
	}
	return PushResult{Success: false, Platform: "fcm", Error: "UNKNOWN", Message: "FCM delivery failed", StatusCode: http.StatusBadGateway}
}

func extractFcmErrorCode(body []byte, statusCode int) string {
	var parsed struct {
		Error struct {
			Status  string `json:"status"`
			Details []struct {
				ErrorCode string `json:"errorCode"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		for _, d := range parsed.Error.Details {
			if d.ErrorCode != "" {
				return d.ErrorCode
			}
		}
		if parsed.Error.Status != "" {
			return parsed.Error.Status
		}
	}
	return fmt.Sprintf("HTTP_%d", statusCode)
}

// --- HTTP Server & Handler ---

type RelayServer struct {
	cfg           Config
	apns          *ApnsClient
	fcm           *FcmClient
	ipLimiter     *rateLimiter
	tokenLimiter  *rateLimiter
	globalLimiter *rateLimiter
}

func newRelayServer(cfg Config, apns *ApnsClient, fcm *FcmClient) *RelayServer {
	return &RelayServer{
		cfg:           cfg,
		apns:          apns,
		fcm:           fcm,
		ipLimiter:     newRateLimiter(cfg.RateIPPerMin, cfg.RateIPBurst, 50000),
		tokenLimiter:  newRateLimiter(cfg.RateTokenPerMin, cfg.RateTokenBurst, 100000),
		globalLimiter: newRateLimiter(cfg.RateGlobalPerMin, cfg.RateGlobalBurst, 4),
	}
}

func (s *RelayServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/v1/config", s.handleConfig)
	mux.HandleFunc("/v1/push", s.handlePush)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, private")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Published Cloudflare proxy IPv4/IPv6 ranges: CF-Connecting-IP is only trusted
// when Apache's PROXY-protocol-derived X-Real-IP falls inside one of these networks.
var cloudflareProxyNets = func() []*net.IPNet {
	cidrs := []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

func isCloudflareProxy(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range cloudflareProxyNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *RelayServer) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if s.cfg.TrustCFHeaders && ip != nil && ip.IsLoopback() {
		xriStr := strings.TrimSpace(r.Header.Get("X-Real-IP"))
		xri := net.ParseIP(xriStr)
		if xri != nil {
			// Only trust CF-Connecting-IP if Apache's verified peer IP is a Cloudflare proxy edge.
			if isCloudflareProxy(xri) {
				if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); net.ParseIP(cf) != nil {
					return cf
				}
			}
			return xriStr
		}
		// When X-Real-IP is absent, use the rightmost non-empty X-Forwarded-For entry
		// (the hop appended by the trusted reverse proxy) rather than the spoofable leftmost value.
		if xffVals := r.Header.Values("X-Forwarded-For"); len(xffVals) > 0 {
			for i := len(xffVals) - 1; i >= 0; i-- {
				parts := strings.Split(xffVals[i], ",")
				for j := len(parts) - 1; j >= 0; j-- {
					last := strings.TrimSpace(parts[j])
					if last == "" {
						continue
					}
					if net.ParseIP(last) != nil {
						return last
					}
					return host
				}
			}
		}
	}
	return host
}

func (s *RelayServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": "aipbx-push-relay",
		"version": serviceVersion,
		"apns":    s.apns != nil,
		"fcm":     s.fcm != nil,
	})
}

func (s *RelayServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED"})
		return
	}
	fcmCfg := map[string]any{"enabled": false}
	if s.fcm != nil {
		fcmCfg = map[string]any{
			"enabled":    true,
			"project_id": s.fcm.projectID,
			"app_id":     s.fcm.appID,
			"api_key":    s.fcm.apiKey,
			"sender_id":  s.fcm.senderID,
		}
	}
	apnsCfg := map[string]any{"enabled": false}
	if s.apns != nil {
		apnsCfg = map[string]any{
			"enabled":     true,
			"bundle_id":   s.apns.bundleID,
			"environment": s.apns.env,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"version": serviceVersion,
		"apns":    apnsCfg,
		"fcm":     fcmCfg,
	})
}

type pushRequest struct {
	Platform string         `json:"platform"`
	Voip     bool           `json:"voip"`
	Token    string         `json:"token"`
	Payload  map[string]any `json:"payload"`
}

func sanitizePayload(raw map[string]any) (map[string]string, error) {
	if len(raw) > maxPayloadKeys {
		return nil, errors.New("too many payload keys")
	}
	clean := make(map[string]string, len(raw))
	for k, v := range raw {
		if k == "aps" || !rePayloadKey.MatchString(k) {
			continue
		}
		var str string
		switch val := v.(type) {
		case string:
			str = val
		case float64:
			if val == math.Trunc(val) && val >= float64(math.MinInt64) && val < float64(math.MaxInt64) {
				str = strconv.FormatInt(int64(val), 10)
			} else {
				str = strconv.FormatFloat(val, 'f', -1, 64)
			}
		case bool:
			str = strconv.FormatBool(val)
		case nil:
			continue
		default:
			return nil, fmt.Errorf("non-scalar value for payload key %q", k)
		}
		limit := maxPayloadValueLen
		if k == "body" {
			limit = maxBodyValueLen
		}
		str = truncateUTF8Bytes(str, limit)
		clean[k] = str
	}
	if act := clean["action"]; act != "" && !reAction.MatchString(act) {
		return nil, errors.New("invalid payload action")
	}
	return clean, nil
}

func tokenHashPrefix(token string) string {
	h := sha256.Sum256([]byte(token))
	return fmt.Sprintf("%x", h[:8])
}

func (s *RelayServer) handlePush(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, PushResult{Success: false, Error: "METHOD_NOT_ALLOWED", Message: "POST required"})
		return
	}

	now := time.Now()
	if !s.globalLimiter.Allow("global", now) {
		writeJSON(w, http.StatusTooManyRequests, PushResult{Success: false, Error: "RATE_LIMITED", Message: "Global rate limit exceeded"})
		return
	}
	ip := s.clientIP(r)
	if !s.ipLimiter.Allow(ip, now) {
		writeJSON(w, http.StatusTooManyRequests, PushResult{Success: false, Error: "RATE_LIMITED", Message: "Client IP rate limit exceeded"})
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, PushResult{Success: false, Error: "READ_ERROR", Message: "Could not read body"})
		return
	}
	if len(bodyBytes) > maxRequestBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, PushResult{Success: false, Error: "BODY_TOO_LARGE", Message: "Request body exceeds 16 KiB"})
		return
	}

	var req pushRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, PushResult{Success: false, Error: "INVALID_JSON", Message: "Malformed JSON body"})
		return
	}

	platform := strings.ToLower(strings.TrimSpace(req.Platform))
	token := strings.TrimSpace(req.Token)

	switch platform {
	case "apns":
		if s.apns == nil {
			writeJSON(w, http.StatusServiceUnavailable, PushResult{Success: false, Platform: "apns", Error: "NOT_CONFIGURED", Message: "APNs relay channel is not configured"})
			return
		}
		if !reApnsToken.MatchString(token) {
			writeJSON(w, http.StatusBadRequest, PushResult{Success: false, Platform: "apns", Error: "BadDeviceToken", Message: "Invalid APNs device token format"})
			return
		}
		token = strings.ToLower(token)
	case "fcm":
		if s.fcm == nil {
			writeJSON(w, http.StatusServiceUnavailable, PushResult{Success: false, Platform: "fcm", Error: "NOT_CONFIGURED", Message: "FCM relay channel is not configured"})
			return
		}
		if !reFcmToken.MatchString(token) {
			writeJSON(w, http.StatusBadRequest, PushResult{Success: false, Platform: "fcm", Error: "INVALID_ARGUMENT", Message: "Invalid FCM registration token format"})
			return
		}
	default:
		writeJSON(w, http.StatusBadRequest, PushResult{Success: false, Error: "INVALID_PLATFORM", Message: "platform must be 'apns' or 'fcm'"})
		return
	}

	if !s.tokenLimiter.Allow(platform+":"+tokenHashPrefix(token), now) {
		writeJSON(w, http.StatusTooManyRequests, PushResult{Success: false, Platform: platform, Error: "RATE_LIMITED", Message: "Target device rate limit exceeded"})
		return
	}

	cleanPayload, err := sanitizePayload(req.Payload)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, PushResult{Success: false, Platform: platform, Error: "INVALID_PAYLOAD", Message: err.Error()})
		return
	}

	var res PushResult
	if platform == "apns" {
		res = s.apns.Send(r.Context(), token, cleanPayload, req.Voip)
	} else {
		res = s.fcm.Send(r.Context(), token, cleanPayload)
	}

	status := res.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	action := cleanPayload["action"]
	if action == "" {
		action = "incoming_call"
	}
	// Privacy-preserving operational log: zero PII, zero tokens, zero caller info.
	log.Printf("push platform=%s voip=%t action=%s ok=%t err=%s ms=%d",
		platform, req.Voip, action, res.Success, res.Error, time.Since(start).Milliseconds())

	writeJSON(w, status, res)
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	cfg := loadConfigFromEnv()

	apnsClient, err := newApnsClient(cfg)
	if err != nil {
		log.Fatalf("APNs init failed: %v", err)
	}
	fcmClient, err := newFcmClient(cfg)
	if err != nil {
		log.Fatalf("FCM init failed: %v", err)
	}
	if apnsClient == nil && fcmClient == nil {
		log.Fatalf("Neither APNs nor FCM is configured; refusing to start")
	}

	srv := newRelayServer(cfg, apnsClient, fcmClient)
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("aipbx-push-relay v%s listening on %s (apns=%t fcm=%t)",
			serviceVersion, cfg.ListenAddr, apnsClient != nil, fcmClient != nil)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
}
