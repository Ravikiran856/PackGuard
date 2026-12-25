# PackGuard Hosting & Deployment Guide

## 1. Local Container Stack (`docker-compose`)

```bash
# 1. Ensure packguard_backend/.env exists (never commit it)
docker compose up --build
```

Verify liveness and readiness:
- `GET http://127.0.0.1:8000/v1/health` -> `200 {"status": "ok", ...}`
- `GET http://127.0.0.1:8000/v1/ready` -> `200 {"status": "ready", ...}`

---

## 2. Production Configuration Checklist

Before deploying, verify all production flags are set:
- `ENVIRONMENT=production` (enforces startup safety checks)
- `ALLOW_DEV_AUTH_BYPASS=false`
- `SESSION_REQUIRED=true`
- `POLICY_MODE=approval`
- `ALLOW_BEARER_AGENT_FALLBACK=false`
- `CORS_ALLOWED_ORIGINS=https://your-dashboard.example.com` (never `*`)
- `SESSION_JWT_SECRET` generated uniquely for production:
  ```bash
  python -c "import secrets; print(secrets.token_urlsafe(48))"
  ```
- Firebase Auth + Firestore enabled (`FIREBASE_PROJECT_ID` and `FIREBASE_CREDENTIALS_PATH`). **Never commit service account JSON keys to Git.**

---

## 3. Primary Deployment: Google Cloud Run

### A. Store Secrets in Secret Manager
```bash
# 1. Store Firebase service account JSON (from local secure file, never in Git)
gcloud secrets create packguard-firebase-sa --data-file=/path/to/firebase-sa.json

# 2. Store production SESSION_JWT_SECRET (generate locally first)
python -c "import secrets; print(secrets.token_urlsafe(48))" | gcloud secrets create packguard-session-jwt-secret --data-file=-
```

### B. Build & Deploy
```bash
gcloud builds submit packguard_backend --tag gcr.io/YOUR_PROJECT_ID/packguard-backend:latest

gcloud run deploy packguard-backend \
  --image gcr.io/YOUR_PROJECT_ID/packguard-backend:latest \
  --platform managed \
  --region us-central1 \
  --allow-unauthenticated \
  --port 8000 \
  --memory 1Gi \
  --cpu 1 \
  --set-env-vars "ENVIRONMENT=production,ALLOW_DEV_AUTH_BYPASS=false,SESSION_REQUIRED=true,POLICY_MODE=approval,ALLOW_BEARER_AGENT_FALLBACK=false,FIREBASE_PROJECT_ID=YOUR_PROJECT_ID,FIREBASE_CREDENTIALS_PATH=/secrets/firebase-sa.json,CORS_ALLOWED_ORIGINS=https://your-dashboard.example.com" \
  --set-secrets "/secrets/firebase-sa.json=packguard-firebase-sa:latest,SESSION_JWT_SECRET=packguard-session-jwt-secret:latest"
```

### C. HTTPS, Custom Domain & Uptime Checks
- Cloud Run automatically provides managed **HTTPS** (`https://packguard-backend-xxxx.run.app`).
- Optional custom domain: Cloud Run -> **Manage Custom Domains** -> map `api.yourdomain.com` and add the DNS CNAME/A records.
- **Uptime & Readiness Checks:** In Google Cloud Monitoring -> **Uptime Checks**, configure an HTTPS check every 1 minute against `/v1/ready` expecting HTTP `200` and `"status":"ready"`.
- **Error Monitoring:** Set `SENTRY_DSN` in Cloud Run secrets/env vars (or export structured JSON logs from stdout to Cloud Logging alerts on `level="ERROR"`).

---

## 4. Alternative Deployment: Render

1. Create a new **Web Service** connected to your repository with:
   - **Root Directory:** `packguard_backend`
   - **Environment:** `Docker`
   - **Health Check Path:** `/v1/ready`
2. In Render Dashboard -> **Secret Files**, add `/secrets/firebase-sa.json` with your Firebase service account JSON.
3. In **Environment Variables**, set all variables from `packguard_backend/.env.production.example` (including a newly generated `SESSION_JWT_SECRET`).
4. Render provides automatic **HTTPS** and supports custom domains under **Settings -> Custom Domains**.

---

## 5. Pre-Deploy Testing with an HTTPS Tunnel

Test the mobile Flutter app and laptop agent against your local backend over HTTPS before deploying:

```bash
# Option 1: Cloudflare Tunnel (no account required)
cloudflared tunnel --url http://127.0.0.1:8000

# Option 2: ngrok
ngrok http 8000
```

Use the generated `https://...` URL in the client instructions below.

---

## 6. Pointing Clients at the Hosted URL

### Laptop Agent (`packguard_agent`)
```powershell
# PowerShell
$env:PACKGUARD_API_URL = "https://your-packguard-backend.run.app"
packguard login
packguard status
```
```bash
# bash / zsh
export PACKGUARD_API_URL="https://your-packguard-backend.run.app"
packguard login
packguard status
```

### Mobile App (`packguard_flutter`)
Build or run Flutter with `--dart-define=API_BASE_URL=...`:
```bash
cd packguard_flutter
flutter run --dart-define=API_BASE_URL=https://your-packguard-backend.run.app/api/v1
```
