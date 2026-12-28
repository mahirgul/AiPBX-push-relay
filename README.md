# AiPBX Push Relay

Stateless, zero-database push notification relay for self-hosted AiPBX servers delivering notifications to the official App Store / TestFlight iOS app (`mhrgl.AiPBX.bid`, Apple APNs & PushKit VoIP) and official Google Play Android app (`com.mhrgl.AiPBX`, Firebase Cloud Messaging HTTP v1).

## Privacy & Security
- Zero database, zero disk persistence, zero logging of device tokens, caller IDs, or message text.
- Persistent HTTP/2 upstream pooling to Apple APNs and Google FCM v1.
- In-memory per-IP, per-target-token, and global token-bucket rate limiting.
- Strict payload schema & device token format validation.

## Endpoints
- `GET /health` — liveness & enabled channels (`apns`, `fcm`)
- `GET /v1/config` — public client bootstrap metadata (no secrets)
- `POST /v1/push` — relays a single `apns` (alert or `voip`) or `fcm` notification
