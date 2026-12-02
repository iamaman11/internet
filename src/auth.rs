//! Render the existing VM auth record into the single native sing-box owner.
//! No Vault commands, output of credential data, or network activity here.
use crate::{config, model::ROUTES};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use curve25519_dalek::montgomery::MontgomeryPoint;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::Ipv4Addr;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Auth {
    schema: String,
    vless_direct_uuid: String,
    vless_warp_uuid: String,
    hy2_direct_password: String,
    hy2_warp_password: String,
    proxy_user: String,
    proxy_password: String,
    reality_direct_private: String,
    reality_warp_private: String,
    reality_direct_short_id: String,
    reality_warp_short_id: String,
}

fn lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn canonical_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                lower_hex(b)
            }
        })
}

fn public_key(private: &str) -> Result<String, &'static str> {
    let mut raw = [0_u8; 32];
    if private.len() != 43 || URL_SAFE_NO_PAD.decode_slice(private, &mut raw).ok() != Some(32) {
        return Err("AUTH_REALITY_INVALID");
    }
    Ok(URL_SAFE_NO_PAD.encode(MontgomeryPoint::mul_base_clamped(raw).to_bytes()))
}

pub fn public_ipv4(raw: &str) -> Result<Ipv4Addr, &'static str> {
    let ip: Ipv4Addr = raw.parse().map_err(|_| "VM_IPV4_INVALID")?;
    let [a, b, c, d] = ip.octets();
    if ip.to_string() != raw
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0 && !matches!(d, 9 | 10))
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && matches!(b, 18 | 19))
    {
        return Err("VM_IPV4_INVALID");
    }
    Ok(ip)
}

/// Only the existing auth schema is accepted. A native configuration never
/// contains the server's Reality private keys. Return stable non-secret errors.
pub fn render(input: &[u8], vm_ip: &str) -> Result<Value, &'static str> {
    let auth: Auth = serde_json::from_slice(input).map_err(|_| "AUTH_JSON_OR_FIELDS_INVALID")?;
    if auth.schema != "internet-vm-auth-v1" {
        return Err("AUTH_SCHEMA_INVALID");
    }
    if !canonical_uuid(&auth.vless_direct_uuid) || !canonical_uuid(&auth.vless_warp_uuid) {
        return Err("AUTH_UUID_INVALID");
    }
    for id in [&auth.reality_direct_short_id, &auth.reality_warp_short_id] {
        if id.len() != 16 || !id.bytes().all(lower_hex) {
            return Err("AUTH_SHORT_ID_INVALID");
        }
    }
    for password in [
        &auth.hy2_direct_password,
        &auth.hy2_warp_password,
        &auth.proxy_password,
    ] {
        if password.chars().count() < 24 {
            return Err("AUTH_PASSWORD_TOO_SHORT");
        }
    }
    crate::egress::credential_line(&auth.proxy_user, &auth.proxy_password)
        .map_err(|_| "AUTH_PROXY_INVALID")?;
    let endpoint = public_ipv4(vm_ip)?.to_string();
    let mut outbounds = Vec::new();
    for (mode, port, uuid, private, short_id) in [
        (
            "direct",
            443,
            &auth.vless_direct_uuid,
            &auth.reality_direct_private,
            &auth.reality_direct_short_id,
        ),
        (
            "warp",
            5443,
            &auth.vless_warp_uuid,
            &auth.reality_warp_private,
            &auth.reality_warp_short_id,
        ),
    ] {
        outbounds.push(json!({
            "type": "vless", "tag": format!("{mode}-vless"),
            "server": endpoint, "server_port": port, "uuid": uuid,
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": true, "server_name": "www.cloudflare.com",
                "utls": {"enabled": true, "fingerprint": "chrome"},
                "reality": {
                    "enabled": true, "public_key": public_key(private)?,
                    "short_id": short_id,
                },
            },
        }));
    }
    for (mode, port, password) in [
        ("direct", 8443, &auth.hy2_direct_password),
        ("warp", 9444, &auth.hy2_warp_password),
    ] {
        outbounds.push(json!({
            "type": "hysteria2", "tag": format!("{mode}-hysteria2"),
            "server": endpoint, "server_port": port, "password": password,
            "tls": {"enabled": true, "server_name": "miu.alegria.by", "alpn": ["h3"]},
        }));
    }
    for mode in ["direct", "warp"] {
        outbounds.push(json!({
            "type": "urltest", "tag": format!("{mode}-auto"),
            "outbounds": [format!("{mode}-hysteria2"), format!("{mode}-vless")],
            "url": "https://www.gstatic.com/generate_204", "interval": "5m",
        }));
    }
    for target in ["desktop", "wsl"] {
        outbounds.push(json!({
            "type": "selector", "tag": format!("{target}-selector"),
            "outbounds": ROUTES, "default": "direct-auto",
        }));
    }
    let native = json!({
        "log": {"level": "warn", "timestamp": true},
        "dns": {"servers": [{"type": "local", "tag": "local-dns"}], "final": "local-dns"},
        "inbounds": [
            {"type": "mixed", "tag": "desktop-in", "listen": "127.0.0.1", "listen_port": 2080},
            {"type": "mixed", "tag": "wsl-in", "listen": "127.0.0.1", "listen_port": 2081,
             "users": [{"username": auth.proxy_user, "password": auth.proxy_password}]},
        ],
        "outbounds": outbounds,
        "route": {
            "rules": [
                {"inbound": ["desktop-in"], "outbound": "desktop-selector"},
                {"inbound": ["wsl-in"], "outbound": "wsl-selector"},
            ],
            "final": "desktop-selector", "default_domain_resolver": "local-dns",
        },
        "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}},
    });
    config::validate(&native)?;
    Ok(native)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        json!({
            "schema": "internet-vm-auth-v1",
            "vless_direct_uuid": "12345678-1234-1234-1234-123456789012",
            "vless_warp_uuid": "12345678-1234-1234-1234-123456789013",
            "hy2_direct_password": "fixture-direct-password-1234",
            "hy2_warp_password": "fixture-warp-password-123456",
            "proxy_user": "fixture",
            "proxy_password": "fixture-proxy-password-12345",
            "reality_direct_private": URL_SAFE_NO_PAD.encode([1_u8; 32]),
            "reality_warp_private": URL_SAFE_NO_PAD.encode([2_u8; 32]),
            "reality_direct_short_id": "0123456789abcdef",
            "reality_warp_short_id": "abcdef0123456789",
        })
    }

    fn from_value(v: &Value, ip: &str) -> Result<Value, &'static str> {
        render(&serde_json::to_vec(v).unwrap(), ip)
    }

    #[test]
    fn native_config_has_only_public_reality_keys_and_inactive_tun() {
        let auth = fixture();
        let c = from_value(&auth, "8.8.8.8").unwrap();
        assert_eq!(c["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(c["outbounds"].as_array().unwrap().len(), 8);
        let serialized = c.to_string();
        for field in ["reality_direct_private", "reality_warp_private"] {
            assert!(!serialized.contains(auth[field].as_str().unwrap()));
        }
        assert_eq!(
            c["outbounds"][0]["tls"]["reality"]["public_key"],
            public_key(auth["reality_direct_private"].as_str().unwrap()).unwrap()
        );
        assert_ne!(c["outbounds"][0]["uuid"], c["outbounds"][1]["uuid"]);
        assert_eq!(c["outbounds"][0]["server"], "8.8.8.8");
    }

    #[test]
    fn rejects_invalid_auth_and_nonpublic_addresses() {
        let mut auth = fixture();
        for ip in ["", "127.0.0.1", "203.0.113.7", "100.64.0.1", "224.0.0.1"] {
            assert_eq!(from_value(&auth, ip).unwrap_err(), "VM_IPV4_INVALID");
        }
        auth["reality_direct_private"] = json!("invalid");
        assert_eq!(
            from_value(&auth, "8.8.8.8").unwrap_err(),
            "AUTH_REALITY_INVALID"
        );
        auth["unexpected"] = json!("never expose this");
        assert_eq!(
            from_value(&auth, "8.8.8.8").unwrap_err(),
            "AUTH_JSON_OR_FIELDS_INVALID"
        );
    }
}
