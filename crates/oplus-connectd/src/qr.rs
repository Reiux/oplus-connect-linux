use serde::Serialize;

pub const DEFAULT_QR_BASE_URL: &str = "https://pc-assistant-cn.allawnfs.com/h5/index.html";

#[derive(Debug, Clone, Serialize)]
pub struct QrInfo {
    pub addr: String,
    pub ssid: String,
    pub dvd: String,
    pub d_type: i32,
    pub name: String,
    pub model: String,
    pub ver: i32,
    pub acc: String,
    pub cp: String,
    pub lang: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LanConnectQr {
    pub lan_connect: QrInfo,
}

impl LanConnectQr {
    pub fn build_url(&self, base_url: &str) -> String {
        let json = serde_json::to_string(self).expect("LanConnectQr serialization cannot fail");
        format!("{base_url}?param={json}")
    }
}

pub fn render_terminal_qr(data: &str) -> anyhow::Result<String> {
    let code = qrcode::QrCode::new(data.as_bytes())?;
    let rendered = code
        .render::<qrcode::render::unicode::Dense1x2>()
        .dark_color(qrcode::render::unicode::Dense1x2::Light)
        .light_color(qrcode::render::unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    Ok(rendered)
}
