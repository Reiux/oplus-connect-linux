//! Official OPPO / HeyTap / OnePlus Account Sign-In for O+ Connect Linux.
//!
//! Uses the exact OAuth2/WebSDK endpoints from macOS `O+Connect.app`:
//!   - Embedded WebKitGTK 6.0 login dialog (`id.heytap.com/packages/account_web_sdk` & `pcassistant-account-cn.oppo.com`)
//!   - Intercepts `logonBack.html?code=...&countryCode=...`
//!   - Exchanges `code` -> `accessToken` + `accessDomain` via `/api/v2/account/exchange`
//!   - Fetches profile (`userName`, `accountName`, `userId`/`ssoId`, `avatar`, `country`) via `/api/v2/account/get-user-detail`
//!   - Persists session to `~/.config/oplus-connect-linux/account.json`

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const CLIENT_VERSION: &str = "17.100.15";
const ACCESS_KEY: &str = "pc-assistant-client";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountBrand {
    OppoGlobal,
    OnePlusGlobal,
    OppoChina,
}

impl AccountBrand {
    pub fn api_host(self) -> &'static str {
        match self {
            AccountBrand::OppoGlobal => "pcassistant-account-gl.oppo.com",
            AccountBrand::OnePlusGlobal => "pcassistant-opacc-gl.oppo.com",
            AccountBrand::OppoChina => "pcassistant-account-cn.oppo.com",
        }
    }

    pub fn biz_app_key(self) -> &'static str {
        match self {
            AccountBrand::OppoGlobal | AccountBrand::OppoChina => "8Bn4FenJAasH23ziynsS2u",
            AccountBrand::OnePlusGlobal => "PpGBVhay64GC2iBajrsDfU",
        }
    }

    pub fn access_secret(self) -> &'static str {
        "929er8595lvg3aP8612xqem16yo1npfj71169746xze943u0lkyf6d521b7d7ou6f"
    }

    pub fn callback_url(self) -> String {
        format!("https://{}/html/logonBack.html", self.api_host())
    }

    /// Build the HTML page loaded inside WebKitGTK to launch OPPO/HeyTap's official Account Web SDK.
    pub fn login_html(self) -> String {
        if self == AccountBrand::OppoChina {
            // China OPPO account uses the hosted newIndex.html directly; redirect to it
            return format!(
                r#"<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=https://pcassistant-account-cn.oppo.com/html/newIndex.html?lang=en-US"></head><body></body></html>"#
            );
        }
        let brand_expr = match self {
            AccountBrand::OnePlusGlobal => "AccountClient.supportBrand.oneplus_oversea",
            _ => "AccountClient.supportBrand.oppo",
        };
        let app_key = self.biz_app_key();
        let cb = self.callback_url();
        format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Sign in — OPPO Account</title>
  <style>
    body {{ margin: 0; background: #f7f8fa; font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif; display: flex; align-items: center; justify-content: center; height: 100vh; color: #333; }}
    .msg {{ text-align: center; font-size: 14px; opacity: 0.7; }}
  </style>
</head>
<body>
  <div class="msg">Loading OPPO Account sign-in…</div>
  <script src="https://id.heytap.com/packages/account_web_sdk/index.umd.js"></script>
  <script>
    (function() {{
      var AccountClient = window.account_web_sdk;
      if (!AccountClient) {{
        document.querySelector('.msg').innerText = 'Failed to load HeyTap Account SDK. Check network connection.';
        return;
      }}
      var sdk = new AccountClient({{ brand: {brand_expr}, environment: "prod", enableLog: false }});
      sdk.loginPopper({{
        bizAppKey: "{app_key}",
        callbackUrl: "{cb}",
        language: "en-US",
        onSuccess: function(code) {{
          window.location.href = "{cb}?code=" + encodeURIComponent(code);
        }},
        onCancel: function() {{
          window.location.href = "{cb}?cancel=1";
        }}
      }});
    }})();
  </script>
</body>
</html>"#
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedAccount {
    pub brand: AccountBrand,
    pub access_token: String,
    pub access_domain: Option<String>,
    pub user_name: String,
    pub account_name: String,
    pub sso_id: String,
    pub account_digest: String,
    pub mask_mobile: Option<String>,
    pub mask_email: Option<String>,
    pub country: Option<String>,
    pub avatar_url: Option<String>,
    pub signed_in_at: u64,
}

fn account_store_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join(".config")
        .join("oplus-connect-linux")
        .join("account.json")
}

pub fn load_saved_account() -> Option<SavedAccount> {
    let raw = std::fs::read_to_string(account_store_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_account(acc: &SavedAccount) -> Result<(), String> {
    let path = account_store_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let json = serde_json::to_string_pretty(acc).map_err(|e| e.to_string())?;
    std::fs::write(&path, json).map_err(|e| e.to_string())
}

pub fn clear_saved_account() {
    let _ = std::fs::remove_file(account_store_path());
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sha256_hex(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(h.finalize())
}

/// Extract `code` query parameter from a `logonBack.html?code=...` callback URL.
pub fn extract_oauth_code(url: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "code" && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Exchange an OAuth `code` for an OPPO Account `accessToken`, fetch user details, and save locally.
pub fn complete_oauth_login(brand: AccountBrand, code: &str) -> Result<SavedAccount, String> {
    let ts = now_ms();
    let app_key = brand.biz_app_key();
    let secret = brand.access_secret();

    // 1. Exchange code -> accessToken + accessDomain
    let sign_str = format!(
        "appKey={app_key}&code={code}&get&/v2/account/exchange&{ts}&{secret}"
    )
    .to_lowercase();
    let sign = sha256_hex(&sign_str);
    let url = format!(
        "https://{}/api/v2/account/exchange?code={}&appKey={}",
        brand.api_host(),
        code,
        app_key
    );
    let resp: serde_json::Value = ureq::get(&url)
        .set("version", CLIENT_VERSION)
        .set("accessKey", ACCESS_KEY)
        .set("timestamp", &ts.to_string())
        .set("sign", &sign)
        .call()
        .map_err(|e| format!("Exchange request failed: {e}"))?
        .into_json()
        .map_err(|e| format!("Exchange JSON parse failed: {e}"))?;

    let data = resp
        .get("data")
        .ok_or_else(|| format!("Exchange returned error: {resp}"))?;
    let access_token = data
        .get("accessToken")
        .and_then(|x| x.as_str())
        .ok_or_else(|| format!("Missing accessToken in response: {resp}"))?
        .to_string();
    let access_domain = data
        .get("accessDomain")
        .and_then(|x| x.as_str())
        .map(String::from);

    // 2. Fetch user profile via /api/v2/account/get-user-detail
    let ts2 = now_ms();
    let sign_str2 = format!(
        "appKey={app_key}&token={access_token}&get&/v2/account/get-user-detail&{ts2}&{secret}"
    )
    .to_lowercase();
    let sign2 = sha256_hex(&sign_str2);

    let detail_base = access_domain
        .as_deref()
        .filter(|d| d.starts_with("http"))
        .map(|d| d.trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("https://{}", brand.api_host()));
    let detail_url = format!(
        "{detail_base}/api/v2/account/get-user-detail?appKey={app_key}&token={access_token}"
    );
    let detail_resp: serde_json::Value = ureq::get(&detail_url)
        .set("version", CLIENT_VERSION)
        .set("accessKey", ACCESS_KEY)
        .set("timestamp", &ts2.to_string())
        .set("sign", &sign2)
        .call()
        .map_err(|e| format!("get-user-detail failed: {e}"))?
        .into_json()
        .map_err(|e| format!("get-user-detail JSON parse failed: {e}"))?;

    let d = detail_resp.get("data").unwrap_or(&detail_resp);
    let user_name = d
        .get("userName")
        .and_then(|x| x.as_str())
        .unwrap_or("OPPO User")
        .to_string();
    let account_name = d
        .get("accountName")
        .and_then(|x| x.as_str())
        .unwrap_or(&user_name)
        .to_string();
    let sso_id = d
        .get("userId")
        .and_then(|x| x.as_str().map(String::from).or_else(|| x.as_i64().map(|n| n.to_string())))
        .unwrap_or_default();
    let account_digest = if sso_id.is_empty() {
        "000000".to_string()
    } else {
        sha256_hex(&sso_id)[..6].to_uppercase()
    };

    let avatar_url = d.get("avatar").and_then(|a| {
        a.as_str()
            .map(String::from)
            .or_else(|| a.get("default").and_then(|x| x.as_str()).map(String::from))
    });

    let saved = SavedAccount {
        brand,
        access_token,
        access_domain,
        user_name,
        account_name,
        sso_id,
        account_digest,
        mask_mobile: d.get("maskMobile").and_then(|x| x.as_str()).map(String::from),
        mask_email: d.get("maskEmail").and_then(|x| x.as_str()).map(String::from),
        country: d.get("country").and_then(|x| x.as_str()).map(String::from),
        avatar_url,
        signed_in_at: ts2,
    };
    save_account(&saved)?;
    Ok(saved)
}

/// Sign out from OPPO Account server and remove local credentials.
pub fn logout_account(acc: &SavedAccount) {
    let ts = now_ms();
    let app_key = acc.brand.biz_app_key();
    let secret = acc.brand.access_secret();
    let sign_str = format!(
        "appKey={app_key}&token={}&get&/v2/account/logout&{ts}&{secret}",
        acc.access_token
    )
    .to_lowercase();
    let sign = sha256_hex(&sign_str);
    let base = acc
        .access_domain
        .as_deref()
        .filter(|d| d.starts_with("http"))
        .map(|d| d.trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("https://{}", acc.brand.api_host()));
    let url = format!(
        "{base}/api/v2/account/logout?appKey={app_key}&token={}",
        acc.access_token
    );
    let _ = ureq::get(&url)
        .set("version", CLIENT_VERSION)
        .set("accessKey", ACCESS_KEY)
        .set("timestamp", &ts.to_string())
        .set("sign", &sign)
        .call();
    clear_saved_account();
}
