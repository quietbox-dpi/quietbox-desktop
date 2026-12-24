//! Turkish text for what the other crates hand over in English.

/// The name in the configuration of the profile the setup makes, and what the user sees.
pub const SCAN_PROFILE: &str = "Automatic";
const SCAN_PROFILE_SHOWN: &str = "Otomatik";

pub fn shown_profile(name: &str) -> &str {
    if name == SCAN_PROFILE { SCAN_PROFILE_SHOWN } else { name }
}

pub fn stored_profile(name: &str) -> &str {
    if name == SCAN_PROFILE_SHOWN { SCAN_PROFILE } else { name }
}

pub fn category(name: &str) -> &str {
    match name {
        "Gaming & Community" => "Oyun ve Topluluk",
        "Developer, Links & Hosting" => "Yazılım ve Bağlantı",
        "eSIM Stores" | "eSIM stores" => "eSIM Mağazaları",
        "Radio, Audio & Media" => "Radyo, Ses ve Medya",
        "Sports & Tickets" => "Spor ve Bilet",
        "News & Reference" => "Haber ve Kaynak",
        quietbox_common::CUSTOM => "Özel Siteler",
        // still in the configuration of older versions
        "VPN providers" => "VPN Sağlayıcıları",
        "Crypto exchanges" => "Kripto Borsaları",
        _ => name,
    }
}

/// In this order, because some contain others.
const ERRORS: &[(&str, &str)] = &[
    ("empty strategy", "bayraklar boş olamaz"),
    ("unsupported option", "desteklenmeyen seçenek"),
    ("unsupported desync mode", "desteklenmeyen desync modu"),
    ("unsupported fooling", "desteklenmeyen fooling türü"),
    ("only one split mode is allowed", "yalnızca bir bölme modu kullanılabilir"),
    ("--dpi-desync is missing", "--dpi-desync eksik"),
    ("fakes need --dpi-desync-ttl or --dpi-desync-fooling", "sahte paketler için --dpi-desync-ttl veya --dpi-desync-fooling gerekli"),
    ("repeats must be 1-64", "tekrar sayısı 1-64 arasında olmalı"),
    ("split modes only support a positive number as seqovl", "bölme modlarında seqovl pozitif bir sayı olmalı"),
    ("needs --split-pos or --tlsrec", "--split-pos veya --tlsrec gerekli"),
    ("altorder must be 0-3 plus 0, 8 or 16", "altorder 0-3 ile 0, 8 veya 16'nın toplamı olmalı"),
    ("more than 64 split positions", "en fazla 64 bölme konumu girilebilir"),
    ("invalid split position", "geçersiz bölme konumu"),
    ("invalid number", "geçersiz sayı"),
    ("invalid fake-tls-mod", "geçersiz fake-tls-mod"),
    ("expected 0xHEX, got", "0xHEX biçiminde olmalı, girilen:"),
    ("invalid '", "geçersiz değer '"),
    ("invalid DoH address", "Geçersiz DoH adresi"),
    ("invalid DoT port", "Geçersiz DoT portu"),
    ("invalid DoT host", "Geçersiz DoT sunucusu"),
    ("expected https://…, tls://… or an IP address", "https://…, tls://… veya bir IP adresi girin"),
    ("administrator access was not granted", "yönetici izni verilmedi"),
    ("WinDivert driver failed to load", "WinDivert sürücüsü yüklenemedi"),
    ("failed to start elevated helper", "yönetici yardımcısı başlatılamadı"),
    ("the running service did not stop in time", "çalışan servis durmuyor"),
    ("unexpected helper process", "beklenmeyen yardımcı süreç"),
    ("this init system is not supported", "bu sistemin servis yöneticisi desteklenmiyor"),
    ("cannot be used in a service file", "servis dosyasında kullanılamıyor"),
    ("no usable firewall", "kullanılabilir güvenlik duvarı yok"),
    ("a part of the service stopped", "servisin bir bölümü durdu"),
    ("the strategy of", "strateji paketlere uygun değil:"),
    (" is not for packets", ""),
    ("not a packet strategy", "strateji paketlere uygun değil"),
    ("settings: ", "ayarlar: "),
    (" is missing", " bulunamadı"),
    ("Permission denied", "İzin verilmedi"),
    ("Access is denied", "İzin verilmedi"),
    ("No such file or directory", "Dosya veya klasör bulunamadı"),
    ("The system cannot find the file specified", "Dosya veya klasör bulunamadı"),
    ("The service cannot be started", "Servis başlatılamadı"),
    ("No space left on device", "Diskte yer kalmadı"),
];

/// Anything unknown, such as the output of a system tool, stays as it is.
pub fn error(e: impl ToString) -> String {
    ERRORS.iter().fold(e.to_string(), |s, (english, turkish)| s.replace(english, turkish))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_engine::strategy::Strategy;
    use dns_resolver::Server;

    #[test]
    fn built_in_names_are_translated() {
        for c in quietbox_common::Config::default().categories {
            assert_ne!(category(&c.name), c.name);
        }
        assert_eq!(stored_profile(shown_profile(SCAN_PROFILE)), SCAN_PROFILE);
        assert_eq!(stored_profile(shown_profile("Oyun")), "Oyun");
    }

    /// Fails when the engine words an error differently.
    #[test]
    fn errors_are_translated() {
        for (flags, text) in [
            ("", "bayraklar boş olamaz"),
            ("--dpi-desync=x", "desteklenmeyen desync modu 'x'"),
            ("--dpi-desync=fake", "sahte paketler için --dpi-desync-ttl veya --dpi-desync-fooling gerekli"),
            ("--dpi-desync=fake --x", "desteklenmeyen seçenek '--x'"),
            ("--dpi-desync=fake --dpi-desync-ttl=x", "--dpi-desync-ttl: geçersiz sayı 'x'"),
            ("--dpi-desync=multisplit --ip-id=x", "--ip-id: geçersiz değer 'x'"),
            ("--dpi-desync=multisplit --dpi-desync-split-pos=x", "geçersiz bölme konumu 'x'"),
            ("--dpi-desync-ttl=3", "--dpi-desync eksik"),
            ("--dpi-desync=multisplit,fakedsplit", "yalnızca bir bölme modu kullanılabilir"),
            ("--dpi-desync=multisplit --dpi-desync-repeats=0", "tekrar sayısı 1-64 arasında olmalı"),
            ("--dpi-desync=multisplit --dpi-desync-split-seqovl=midsld", "bölme modlarında seqovl pozitif bir sayı olmalı"),
            ("--disorder", "--split-pos veya --tlsrec gerekli"),
        ] {
            assert_eq!(error(flags.parse::<Strategy>().unwrap_err()), text);
        }
        assert_eq!(error("x".parse::<Server>().err().unwrap()), "https://…, tls://… veya bir IP adresi girin");
        assert_eq!(error("tls://a:x".parse::<Server>().err().unwrap()), "Geçersiz DoT portu");
        assert_eq!(error("the strategy of \"a\" is not for packets"), "strateji paketlere uygun değil: \"a\"");
        assert_eq!(error("WinDivert.dll is missing"), "WinDivert.dll bulunamadı");
        assert_eq!(error("WinDivert64.sys is missing"), "WinDivert64.sys bulunamadı");
        assert_eq!(error("WinDivert driver failed to load: Access is denied"), "WinDivert sürücüsü yüklenemedi: İzin verilmedi");
        assert_eq!(error("failed to start elevated helper"), "yönetici yardımcısı başlatılamadı");
    }
}
