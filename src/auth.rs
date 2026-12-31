//! Passi OIDC Authorization Code + PKCE authentication, HMAC-SHA256 session cookies,
//! and constant-time ingest Bearer token validation.

use axum::http::HeaderMap;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "passi_monitor_session";
pub const LOGGED_OUT_COOKIE_NAME: &str = "passi_monitor_logged_out";

#[derive(Clone)]
pub struct SessionKey([u8; 32]);

impl SessionKey {
    pub fn from_secret(secret: &str) -> Self {
        let digest = Sha256::digest(secret.as_bytes());
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        Self(key)
    }

    pub fn generate_ephemeral() -> Self {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("OS CSPRNG failed");
        Self(key)
    }

    pub fn sign(&self, payload: &str) -> String {
        let b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.0).expect("HMAC key");
        mac.update(b64.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{b64}.{sig}")
    }

    pub fn verify(&self, cookie_val: &str) -> Option<String> {
        let (b64, sig_b64) = cookie_val.split_once('.')?;
        let sig = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.0).expect("HMAC key");
        mac.update(b64.as_bytes());
        let expected = mac.finalize().into_bytes();
        if sig.len() != expected.len() || !bool::from(sig.ct_eq(expected.as_slice())) {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(b64).ok()?;
        String::from_utf8(bytes).ok()
    }
}

pub fn generate_random_token() -> Result<String, &'static str> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| "OS RNG failed")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn verify_bearer_token(headers: &HeaderMap, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let Some(raw) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(token) = raw
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| raw.trim().strip_prefix("bearer "))
        .map(str::trim)
    else {
        return false;
    };
    token.len() == expected.len() && bool::from(token.as_bytes().ct_eq(expected.as_bytes()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionUser {
    pub email: String,
    pub exp: i64,
}

#[derive(Clone)]
struct PendingAuth {
    verifier: String,
    expires: Instant,
}

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub resource: Option<String>,
    pub admin_emails: HashSet<String>,
    pub secure_cookies: bool,
    client: reqwest::Client,
    pending: Arc<Mutex<HashMap<String, PendingAuth>>>,
}

#[derive(Deserialize)]
struct OidcDiscovery {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Deserialize)]
struct JwksDoc {
    keys: Vec<JwkKey>,
}

#[derive(Deserialize)]
struct JwkKey {
    kty: String,
    kid: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Deserialize)]
struct TokenReply {
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct IdTokenClaims {
    email: Option<String>,
    sub: Option<String>,
    aud: serde_json::Value,
    iss: Option<String>,
    exp: Option<u64>,
}

impl OidcConfig {
    pub fn from_environment() -> Option<Self> {
        let env = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let issuer = env("PASSI_OIDC_ISSUER")?;
        let client_id = env("PASSI_OIDC_CLIENT_ID")?;
        let client_secret = env("PASSI_OIDC_CLIENT_SECRET")?;
        let redirect_uri = env("PASSI_OIDC_REDIRECT_URI")?;
        let resource = parse_oidc_resource(env("PASSI_OIDC_RESOURCE").as_deref());
        let admin_emails = parse_admin_emails(env("PASSI_MONITOR_ADMIN_EMAILS").as_deref());
        let secure_cookies = redirect_uri.starts_with("https://");
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .ok()?;
        Some(Self {
            issuer: issuer.trim_end_matches('/').to_owned(),
            client_id,
            client_secret,
            redirect_uri,
            resource,
            admin_emails,
            secure_cookies,
            client,
            pending: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn is_email_allowed(&self, email: &str) -> bool {
        if self.admin_emails.is_empty() {
            return false;
        }
        self.admin_emails
            .contains(&email.trim().to_ascii_lowercase())
    }

    pub async fn start_login(&self, force_prompt_login: bool) -> Result<String, &'static str> {
        let disc = self.discover().await?;
        let state = generate_random_token()?;
        let verifier = generate_random_token()?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        {
            let mut guard = self.pending.lock().expect("oidc pending poisoned");
            let now = Instant::now();
            guard.retain(|_, v| v.expires > now);
            guard.insert(
                state.clone(),
                PendingAuth {
                    verifier,
                    expires: now + Duration::from_secs(600),
                },
            );
        }
        let mut url =
            url::Url::parse(&disc.authorization_endpoint).map_err(|_| "Invalid auth endpoint")?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("client_id", &self.client_id);
            pairs.append_pair("redirect_uri", &self.redirect_uri);
            pairs.append_pair("response_type", "code");
            pairs.append_pair("scope", "openid email profile");
            pairs.append_pair("state", &state);
            pairs.append_pair("code_challenge", &challenge);
            pairs.append_pair("code_challenge_method", "S256");
            if let Some(ref resource) = self.resource {
                pairs.append_pair("resource", resource);
            }
            if force_prompt_login {
                pairs.append_pair("prompt", "login");
            }
        }
        Ok(url.into())
    }

    pub async fn finish_login(&self, code: &str, state: &str) -> Result<SessionUser, &'static str> {
        let pending = {
            let mut guard = self.pending.lock().expect("oidc pending poisoned");
            guard.remove(state)
        };
        let Some(pending) = pending else {
            return Err("Invalid or expired OIDC state");
        };
        if pending.expires <= Instant::now() {
            return Err("Expired OIDC state");
        }
        let disc = self.discover().await?;
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code");
            form.append_pair("code", code);
            form.append_pair("redirect_uri", &self.redirect_uri);
            form.append_pair("client_id", &self.client_id);
            form.append_pair("client_secret", &self.client_secret);
            form.append_pair("code_verifier", &pending.verifier);
            if let Some(ref resource) = self.resource {
                form.append_pair("resource", resource);
            }
            form.finish()
        };
        let token_res = self
            .client
            .post(&disc.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|_| "Token exchange failed")?;
        if !token_res.status().is_success() {
            return Err("Token exchange rejected");
        }
        let reply: TokenReply = token_res.json().await.map_err(|_| "Invalid token JSON")?;
        let id_token = reply.id_token.ok_or("Missing id_token")?;

        let jwks: JwksDoc = self
            .client
            .get(&disc.jwks_uri)
            .send()
            .await
            .map_err(|_| "JWKS fetch failed")?
            .json()
            .await
            .map_err(|_| "Invalid JWKS JSON")?;
        let header = decode_header(&id_token).map_err(|_| "Invalid id_token header")?;
        let jwk = jwks
            .keys
            .iter()
            .find(|k| k.kty == "RSA" && (header.kid.is_none() || k.kid == header.kid))
            .ok_or("Matching RSA JWK not found")?;
        let n = jwk.n.as_deref().ok_or("Missing JWK n")?;
        let e = jwk.e.as_deref().ok_or("Missing JWK e")?;
        let decoding_key = DecodingKey::from_rsa_components(n, e).map_err(|_| "Invalid RSA JWK")?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[&self.client_id]);
        validation.set_issuer(&[&self.issuer]);
        let claims = decode::<IdTokenClaims>(&id_token, &decoding_key, &validation)
            .map_err(|_| "ID token verification failed")?
            .claims;
        let _ = (&claims.aud, &claims.iss, &claims.exp);

        let email = claims
            .email
            .or(claims.sub)
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty())
            .ok_or("ID token missing email")?;
        if !self.is_email_allowed(&email) {
            return Err("Account is not authorized for passi-monitor");
        }
        let exp = (Utc::now() + ChronoDuration::hours(12)).timestamp();
        Ok(SessionUser { email, exp })
    }

    async fn discover(&self) -> Result<OidcDiscovery, &'static str> {
        let url = format!("{}/.well-known/openid-configuration", self.issuer);
        let res = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|_| "OIDC discovery failed")?;
        if !res.status().is_success() {
            return Err("OIDC discovery HTTP error");
        }
        res.json().await.map_err(|_| "Invalid OIDC discovery JSON")
    }
}

pub fn parse_admin_emails(raw: Option<&str>) -> HashSet<String> {
    raw.unwrap_or("admin@passi.cloud")
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .rfind(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

pub fn read_session_user(
    headers: &HeaderMap,
    session_key: &SessionKey,
    admin_emails: &HashSet<String>,
) -> Option<SessionUser> {
    let raw = read_cookie(headers, SESSION_COOKIE_NAME)?;
    let json_str = session_key.verify(&raw)?;
    let user: SessionUser = serde_json::from_str(&json_str).ok()?;
    if user.exp <= Utc::now().timestamp() {
        return None;
    }
    if !admin_emails.contains(&user.email.trim().to_ascii_lowercase()) {
        return None;
    }
    Some(user)
}

pub fn make_session_cookie(session_key: &SessionKey, user: &SessionUser, secure: bool) -> String {
    let payload = serde_json::to_string(user).expect("SessionUser serializes");
    let signed = session_key.sign(&payload);
    let sec = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE_NAME}={signed}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200{sec}")
}

pub fn clear_session_cookie(secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{sec}")
}

pub fn make_logged_out_cookie(secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{LOGGED_OUT_COOKIE_NAME}=1; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600{sec}")
}

pub fn clear_logged_out_cookie(secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{LOGGED_OUT_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{sec}")
}

fn parse_oidc_resource(raw: Option<&str>) -> Option<String> {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => None,
        Some(v) if v.eq_ignore_ascii_case("none") || v.eq_ignore_ascii_case("off") => None,
        Some(v) => Some(v.to_owned()),
    }
}
