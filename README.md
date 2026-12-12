# Cisco Web Manager (v2.0)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI%20%2B%20Python%203.13-009688.svg)](backend/)
[![React](https://img.shields.io/badge/Frontend-React%2018%20%2B%20TypeScript%20%2B%20Tailwind%20v4-38bdf8.svg)](frontend/)
[![Netmiko](https://img.shields.io/badge/SSH-Netmiko%204.x%20%2B%20Paramiko%203.5-orange.svg)](backend/requirements.txt)

Kurum içi Cisco ağ cihazlarının (**Catalyst IOS**, **IOS-XE**, **Nexus NX-OS**) merkezi bir web arayüzü üzerinden güvenli, yetki bazlı (**RBAC + Cihaz Kapsamı**), 4-Göz onaylı ve tam denetlenebilir biçimde yönetilmesini sağlayan kurumsal ağ otomasyon platformu.

> **Güvenlik Tasarımı:** Dry-Run CLI önizleme • Redis/bellek tabanlı cihaz yazma kilidi • Değişiklik öncesi otomatik `pre_change` config snapshot • AES/Fernet Credential Vault • Korumalı Port kilidi • Helpdesk için kalıcı Omurga/Core/`-BB` cihaz izolasyonu.

---

## Ekran Görüntüleri

### Ağ Operasyon Merkezi & İnteraktif Switch Ön Paneli
| Genel Bakış (Dashboard) | İnteraktif Cisco Ön Paneli (24/48 Port + SFP) |
| :---: | :---: |
| ![Genel Bakış](docs/images/02_genel_bakis.png) | ![Switch Ön Paneli](docs/images/04_switch_on_panel.png) |

### Topoloji Haritası, Uyumluluk Denetimi & 4-Göz Onay Kuyruğu
| Canlı CDP/LLDP Topoloji Haritası (Zoom / Pan) | Golden Config Güvenlik Uyumluluğu | 4-Göz Değişiklik Onay Kuyruğu |
| :---: | :---: | :---: |
| ![Topoloji Haritası](docs/images/09_topoloji_haritasi.png) | ![Uyumluluk Denetimi](docs/images/10_uyumluluk_denetimi.png) | ![4-Göz Onay Kuyruğu](docs/images/11_onay_kuyrugu.png) |

---

## Temel Özellikler

### 1. Kurumsal Kimlik Doğrulama & Güvenlik
- **Çoklu Giriş Desteği:** Yerel Hesap (`Argon2`), sıkı grup eşleştirmeli **Active Directory (`LDAP` / `LDAPS`)** ve saf Python **RADIUS (`UDP 1812`)** istemcisi.
- **RFC 2865 / 3579 + Blast-RADIUS Uyumlu RADIUS 2FA:** Offset-20 `Message-Authenticator`, Primary/Secondary failover, 2 adımlı `Access-Challenge` OTP desteği, `Filter-Id`/`Class`/VSA grup-rol eşleştirme (`FortiAuthenticator`, Microsoft NPS, Cisco ISE ile uyumlu) ve Fernet şifreli `Shared Secret`.
- **Global & Akıllı 2FA Politikası:** Break-Glass yerel `admin` muafiyetli zorunlu E-posta 2FA, yeni AD kullanıcılarında otomatik 2FA, tek tıkla toplu 2FA aktivasyonu (`/api/users/bulk-enable-2fa`) ve Brute-Force kilitleme + Sliding Idle Timeout.

### 2. Granüler RBAC, Cihaz Kapsamı & Credential Vault
- **4 Rol:** `Super Admin`, `Network Engineer (L3)`, `Helpdesk / L2 Operator`, `Read-Only / Auditor`.
- **Per-User Device Scope:** Kullanıcı bazlı cihaz erişim sınırı (`Zero-Trust`: ilk kez giren AD/RADIUS `helpdesk` & `read_only` kullanıcılar 0 cihazla başlar).
- **Kalıcı Omurga / Core / `-BB` Koruması:** `core`, `omurga`, `backbone`, `-bb`, `spine`, `nexus` etiketli veya isimli cihazlar Helpdesk kullanıcılarına listelenmez ve API seviyesinde `403` ile engellenir.
- **AES / Fernet Vault:** Cisco SSH şifreleri ve Enable Secret'lar şifreli saklanır; Read-Only rollerde parola ve hassas config çıktıları otomatik maskelenir.

### 3. İnteraktif Switch Yönetimi, Bulucu & Yedekleme
- **Görsel Cisco Ön Panel:** 24/48 port + `MGMT` + `SFP/SFP+` bölmeleri; Up/Down/Shut/Err-Disable renkleri, PoE durumu, Trunk portların otomatik Korumalı Port olarak işaretlenmesi, Dry-Run CLI önizleme ve `write memory`.
- **Akıllı MAC / IP Port Bulucu:** Farklı MAC formatları (`aa:bb:cc`, `aa-bb-cc`, `aabb.ccdd`), ARP IP eşleştirmesi veya port açıklamasından saniyeler içinde switch & port tespiti.
- **Config Yedekleme & Yan Yana Diff:** Zamanlanmış günlük yedek, her değişiklik öncesi otomatik `pre_change` snapshot, filtreli yedek tablosu ve renkli Diff görüntüleyici.
- **Legacy IOS Desteği:** `paramiko>=3.4.0,<4.0.0` ile Catalyst 2960X (IOS 15.x) dahil eski SHA1 KEX / `ssh-rsa` cihazlarla uyumlu SSH bağlantısı.

### 4. L3 Routing, Politika / BGP & Toplu İşlemler
- **L3 Yönetim:** VLAN oluşturma/silme, `show ip route`, Static Route (`0.0.0.0/0` kilitleme korumalı), OSPF ağları.
- **ACL, Prefix-List, Route-Map & BGP:** Cihazda canlı BGP lisans/özellik algılama (`show ip bgp summary` / `show feature`); desteklemeyen kenar cihazlarda (LAN Base / Essentials) otomatik kilitleme.
- **Toplu İşlem Motoru & Güvenli CLI:** VLAN/NTP/Syslog/Banner/SNMP/Özel CLI şablonları, paralel yürütme, tehlikeli komut filtresi (`reload`, `erase`, `format`, `write erase`).

### 5. Topoloji, Golden Config Uyumluluk & 4-Göz Onay Kuyruğu
- **Topoloji & Donanım Envanteri (`/topology`):** Paralel CDP/LLDP taramasıyla interaktif katmanlı ağ haritası (`%45–%300` kaydırıcı + fare tekerleği yakınlaştırma + sürükle-kaydır); `show inventory` & `show switch` ile şasi seri no, Stack üyeleri, PSU/Fan, SFP modül listesi ve Excel uyumlu CSV dışa aktarma.
- **Güvenlik & Golden Config Uyumluluk Denetimi (`/compliance`):** 10 kurumsal Cisco kuralına (`SSH v2`, `VTY Telnet yasağı`, `no ip http server`, `password-encryption`, `aaa new-model`, `NTP`, `Syslog`, `Banner`, `BPDU Guard`, `Err-Disable Recovery`) göre otomatik puanlama, CSV rapor ve tek tıkla 4-Göz düzeltme talebi.
- **4-Göz Değişiklik Onay Kuyruğu (`/approvals`):** Talep oluşturan kullanıcı kendi talebini onaylayamaz (`403 Four-Eyes`); farklı bir Super Admin onayladığında önce otomatik `pre_change` snapshot alınır, komutlar uygulanır ve tam CLI çıktısıyla Denetim Loglarına yazılır.

---

## Sistem Mimarisi

![Üretim Sistem Mimarisi](docs/images/07_sistem_mimarisi.png)

---

## Hızlı Başlangıç (Lokal Demo — Simülatör Switch'lerle)

Gerçek Cisco cihazı gerekmeden yerleşik **Mock Switch Simülatörü** ile tüm özellikleri test edebilirsiniz.

### Gereksinimler
- **Python 3.11+** (3.13 önerilir)
- **Node.js 20+**

### 1. Backend (FastAPI — Port 8000)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```
API Dokümantasyonu (Swagger): `http://127.0.0.1:8000/docs`

### 2. Frontend (React + Vite — Port 5173)
```powershell
cd frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```
Web Arayüzü: `http://127.0.0.1:5173`

### 3. Otomatik Testler
`pytest`/`httpx` artık `requirements-dev.txt` içindedir; `requirements.txt` yalnızca çalışma zamanı bağımlılıklarını içerir.
```powershell
cd backend
.\.venv\Scripts\pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -v
```

### Varsayılan Demo Hesapları (yalnızca `ENVIRONMENT=development` + `SEED_DEMO_DATA=true`)
Production'da `SEED_DEMO_DATA=true` ise backend başlamaz. Bu parolalar herkese açıktır; demo hesapları canlı ortamda asla kullanılmamalıdır.

| Rol | Kullanıcı Adı | Şifre | Açıklama |
| :--- | :--- | :--- | :--- |
| Super Admin (Break-Glass) | `admin` | `Admin123!` | Tam yetki |
| Network Engineer (L3) | `neteng` | `NetEng123!` | Port, VLAN, Routing, Policy/BGP, Bulk, CLI, Talep Oluşturma |
| Helpdesk / L2 Operator | `helpdesk` | `Helpdesk123!` | Yetkili Access portlar + PoE Reset + Port Bulucu |
| Read-Only / Auditor | `auditor` | `Auditor123!` | Salt okunur + maskeli config/CLI |
| Super Admin (2FA Aktif) | `admin2fa` | `Admin123!` | E-posta OTP testi |

---

## Canlı Ortam Kurulumu (Docker Compose / Ubuntu Server)

Production ortamında `cwm-frontend` (Nginx HTTPS 443), `cwm-backend` (izole FastAPI), `cwm-postgres` (PostgreSQL 16) ve `cwm-redis` (Redis 7 AOF) konteynerleriyle tek komutla ayağa kalkar:

```bash
git clone https://github.com/alda-soft/cisco-web-manager.git /opt/cisco-web-manager
cd /opt/cisco-web-manager
sudo bash deploy/ubuntu-setup.sh
```

Detaylı deployment, sertifika ve yedekleme adımları için [Teknik Deployment Dokümanı](docs/02_TEKNIK_DEPLOYMENT_DOKUMANI.md) • [Sistem Mimarisi Rehberi](docs/03_SISTEM_MIMARISI_VE_NASIL_CALISIR.md) • [Helpdesk Kullanım Kılavuzu](docs/01_HELPDESK_KULLANIM_KILAVUZU.md) dosyalarına göz atabilirsiniz.

---

## Güvenlik Uyarısı & Lisans

- Canlı ortamda `.env` dosyasındaki **`VAULT_MASTER_KEY`** değerini mutlaka güvenli bir şifre kasasında yedekleyin; kaybolursa veritabanındaki şifreli SSH parolaları çözülemez.
- Backend, `ENVIRONMENT=development` dışında varsayılan/zayıf `JWT_SECRET_KEY`, geçersiz Fernet `VAULT_MASTER_KEY`, zayıf veya `CHANGE_ME…` yer tutuculu `INIT_ADMIN_PASSWORD` / `REDIS_PASSWORD` ya da `SEED_DEMO_DATA=true` ile başlamayı reddeder (startup guard).
- Switch SSH host key'leri ilk bağlantıda sabitlenir (`SSH_HOST_KEY_POLICY=tofu`). Cihaz bilerek değiştirildiğinde Cihazlar ekranındaki **SSH host key sıfırla** işlemi (`manage_credentials` yetkisi) kullanılır.
- Web CLI read modu yalnızca `show …` (isteğe bağlı tek `| include/exclude/begin/section/count` filtresi) ile `ping`/`traceroute` komutlarını kabul eder; default route (0.0.0.0/0, ::/0) uygulama üzerinden değiştirilemez.
- Bu proje [MIT Lisansı](LICENSE) altında açık kaynak olarak yayınlanmıştır.
