# Cisco Web Manager — Sistem Mimarisi ve Nasıl Çalışır?

Bu doküman, **Cisco Web Manager (v2.0)** platformunun iç mimarisini, güvenlik katmanlarını, Cisco cihazlarıyla SSH üzerinden nasıl haberleştiğini, önbellekleme/performans mekanizmalarını ve denetim akışını teknik olarak açıklar.

---

## 1. Yüksek Seviye Sistem Mimarisi

```mermaid
flowchart LR
    User["Tarayıcı (Admin / L3 / Helpdesk / Auditor)"] -->|HTTPS 443| Nginx["Nginx Reverse Proxy\n(cwm-frontend / React SPA)"]
    Nginx -->|/api/* HTTP| API["FastAPI Backend\n(cwm-backend / Python 3.13)"]
    Nginx -->|Statik Dosyalar| SPA["React 18 + Tailwind v4"]

    API --> PG[("PostgreSQL 16\nEnvanter, Vault, RBAC,\nYedekler, 3 Katmanlı Log")]
    API --> Redis[("Redis 7\nOturumlar, OTP, Cihaz Kilitleri,\nSağlık & Port Önbelleği")]

    API -->|Netmiko + Paramiko 3.5\nSSH 22| Switches["Cisco Switch / Router Filosu\n(IOS / IOS-XE / NX-OS)"]
    API -->|ldap3 389/636| AD["Active Directory\n(LDAP / LDAPS)"]
    API -->|SMTP TLS/SSL| Mail["Kurumsal Mail Sunucusu\n(2FA OTP & Uyarılar)"]
    API -->|HTTPS / UDP 514| Ext["Teams / Slack Webhook\n& SIEM Syslog"]
```

### Teknoloji Yığını
- **Frontend:** React 18, TypeScript, Vite 6, Tailwind CSS v4 (Açık/Koyu tema, Skeleton yükleme ekranları, interaktif Cisco ön panel).
- **Backend:** FastAPI, SQLAlchemy 2.0, Pydantic v2, Argon2 (`argon2-cffi`), PyJWT, Cryptography (`Fernet` AES), `netmiko` + `paramiko>=3.4,<4.0` + `ntc-templates`, `ldap3`, `redis`.
- **Veri & Önbellek Katmanı:** PostgreSQL 16 (kalıcı kayıtlar) + Redis 7 (oturumlar, dağıtık kilitler ve yüksek hızlı önbellek).

---

## 2. Güvenlik ve Kimlik Doğrulama Nasıl Çalışır?

### 2.1. İki Kaynaklı Kimlik Doğrulama ve Sıkı AD Kontrolü
1. **Yerel Hesap (Acil Durum / Kurtarma):** Parolalar **Argon2id** ile tek yönlü özetlenerek saklanır. Art arda başarısız girişlerde Brute-Force koruması hesabı geçici olarak kilitler (`423 Locked`).
2. **Active Directory (LDAP / LDAPS):**
   - Kullanıcı adı otomatik `kullanici@domain` biçiminde AD sunucusuna bind edilir.
   - `memberOf` özniteliği okunarak **Sistem Ayarları → AD Güvenlik Grubu → Rol Eşleştirme** tablosuyla karşılaştırılır.
   - **Sıkı Politika:** Tanımlı güvenlik gruplarından **hiçbirine üye olmayan** AD kullanıcılarının girişi kesin olarak reddedilir.
   - **Zero-Trust İlk Giriş:** Yetkili bir gruptan ilk kez giren `Helpdesk` veya `Read-Only` kullanıcıları otomatik **`0 Cihaz (Onay Bekliyor)`** yetkisiyle oluşturulur; yönetici ilgili kenar switch'leri atayana kadar hiçbir cihazı göremezler.

### 2.2. Oturum Yönetimi, Sliding Idle Timeout ve E-posta 2FA
- Başarılı girişte (2FA açıksa 6 haneli 5 dakikalık OTP doğrulandıktan sonra) benzersiz `sid` (Session ID) içeren imzalı bir **JWT** üretilir.
- Her API isteğinde Redis üzerindeki `session:<sid>` anahtarı kontrol edilir ve TTL süresi (varsayılan 30 dk) **kayan pencere (sliding window)** mantığıyla yenilenir. Kullanıcı işlem yapmazsa Redis anahtarı düşer ve oturum otomatik sonlanır.

### 2.3. Credential Vault (AES / Fernet) ve Maskeleme
- Cisco SSH parolaları, Enable Secret'lar ve SMTP şifresi veritabanına **asla düz metin** yazılmaz; `.env` içindeki `VAULT_MASTER_KEY` kullanılarak **Fernet (AES-128-CBC + HMAC-SHA256)** ile şifrelenir. Config yedekleri (`config_backups`) yeni kayıtlarda `enc:v1:` önekiyle aynı anahtarla şifreli saklanır; anahtar rotasyonu için `VAULT_MASTER_KEY_OLD` kullanılır.
- `Read-Only / Auditor` rolü `running-config`, Diff veya CLI çıktısı görüntülediğinde `mask_cisco_config()` fonksiyonu tüm `secret`, `password`, `snmp-server community`, `tacacs/radius key` satırlarını `********` ile maskeler.

---

## 3. Granüler RBAC ve Cihaz Erişim İzolasyonu Nasıl Çalışır?

Yetkilendirme **iki bağımsız katmanda** uygulanır:

### Katman 1 — Rol Bazlı İşlem Yetkisi (`core/rbac.py`)
| Rol | Ana Yetkiler |
| :--- | :--- |
| **Super Admin** | Tüm sistem, kullanıcılar, Vault, ayarlar ve tüm cihazlarda tam yetki |
| **Network Engineer (L3)** | Cihaz ekleme/düzenleme, tüm portlar (korumalı dahil), VLAN, L3 Routing, ACL/Route-Map/BGP, Config CLI, Toplu İşlem, Yedek/Diff |
| **Helpdesk / L2** | Yalnızca yetkili **kenar switch**'lerde korumasız Access port yönetimi, PoE Reset, Write Memory, MAC/IP Port Bulucu |
| **Read-Only / Auditor** | Salt okunur envanter/port/log/yedek görüntüleme (tüm gizli anahtarlar maskeli) |

### Katman 2 — Cihaz Bazlı Erişim Kapsamı (`services/scope_service.py`)
- Her cihaz API router'ında (`ports`, `vlans`, `cli`, `routing`, `policy`, `devices`, `backups`, `finder`, `bulk`, `dashboard`, `alerts`) `require_device_access` / `get_allowed_device_ids` denetimi çalışır.
- **Helpdesk Kalıcı Omurga / Core / `-BB` Yasağı:** Hostname, etiket, lokasyon veya modelinde `core`, `omurga`, `backbone`, `-bb`/`_bb`/`bb`, `spine`, `nexus`, `dist` geçen cihazlar Helpdesk rolünden **kalıcı olarak filtrelenir** ve doğrudan API çağrısında `403 Forbidden` döner.
- Ek olarak yönetici, kullanıcı bazlı **Sadece Seçili Cihazlar** (`user_device_scopes` & `user_device_access`) kuralıyla her Helpdesk personelini yalnızca kendi şubesinin/katının switch'leriyle sınırlandırabilir.

---

## 4. Cisco Cihazlarla SSH Haberleşmesi ve Güvenli Yazma Akışı

### 4.1. Sürücü Katmanı (`drivers/netmiko_driver.py`)
- **Legacy IOS Uyumluluğu:** `paramiko 3.5.x` (`<4.0.0`) ve `legacy_ssh` seçeneği sayesinde modern Catalyst 9200/9300 (IOS-XE) cihazlarının yanında eski SHA1 KEX / `ssh-rsa` kullanan Catalyst 2960X (IOS 15.x) cihazlarına da sorunsuz bağlanır.
- **Akıllı Çıktı Ayrıştırma (NTC-Templates TextFSM):** Ham Cisco CLI çıktıları (`show interfaces status`, `show power inline`, `show mac address-table`, `show vlan brief`, `show ip route`, `show ip bgp summary`) yapısal JSON nesnelerine dönüştürülür; TextFSM şablonu olmayan çıktılarda güvenli regex fallback devreye girer.
- **Canlı BGP Yetenek Algılama:** ACL/Route-Map/BGP sekmesi açıldığında cihazda `show ip bgp summary` (NX-OS'ta `show feature | include bgp`) çalıştırılır; lisans veya platform gereği BGP desteklemeyen switch'lerde (`% Invalid input`) BGP arayüzü otomatik kilitlenerek hatalı komut gönderimi önlenir.

### 4.2. Güvenli Port / Konfigürasyon Yazma Boru Hattı (Pipeline)

```mermaid
sequenceDiagram
    participant Op as Operatör (Tarayıcı)
    participant API as FastAPI Backend
    participant Redis as Redis Lock & Cache
    participant SW as Cisco Switch (SSH)
    participant PG as PostgreSQL

    Op->>API: 1. CLI Önizle (Dry-Run)
    API->>API: RBAC + Cihaz Kapsamı + Korumalı Port Kontrolü
    API-->>Op: Üretilecek Cisco CLI Komutları (Değişiklik Yok)

    Op->>API: 2. Değişiklikleri Uygula
    API->>Redis: Cihaz Kilidi Al (lock:device:{id})
    API->>SW: Pre-Change Snapshot (show running-config)
    API->>PG: Otomatik Yedek Kaydet (pre_change)
    API->>SW: Konfigürasyon Komutları + write memory
    API->>Redis: Port Önbelleğini Temizle + Kilidi Bırak
    API->>PG: Audit Log + Ham CLI Command Log Kaydet
    API-->>Op: Güncel Port Durumu & Komut Çıktısı
```

- **Dağıtık Cihaz Kilidi (`lock:device:{id}`):** İki operatörün aynı anda aynı switch üzerinde çakışan konfigürasyon uygulamasını engeller.
- **Otomatik Trunk Koruması:** Switch portları okunduğunda `trunk` modundaki tüm uplink portları veritabanında otomatik **Korumalı Port** olarak işaretlenir.
- **Tehlikeli Komut Engeli:** Güvenli CLI ve Toplu İşlem motorunda `reload`, `erase`, `format`, `write erase`, `delete flash:`, `no aaa`, `crypto key zeroize` gibi yıkıcı komutlar uygulama katmanında kesin olarak bloklanır. Web CLI read modu yalnızca `show …` (isteğe bağlı tek `| include/exclude/begin/section/count` filtresi) ve `ping`/`traceroute` komutlarına izin verir. Default route (0.0.0.0/0, ::/0) Web CLI, toplu işlem ve Static Route API üzerinden eklenemez/silinemez; yalnızca cihaz konsolundan değiştirilebilir. Yeni şifreler en az 10 karakter olmalı ve küçük harf / büyük harf / rakam / sembol sınıflarından en az 3'ünü içermelidir; mevcut şifreler girişte geçerli kalır.

---

## 5. Performans ve Önbellekleme Mimarisi

Canlı ağda 10–100+ Cisco switch yönetilirken arayüzün yavaşlamaması için 4 katmanlı performans mimarisi uygulanır:

1. **Arka Plan Sağlık Toplayıcı (`_periodic_health_poller`):** Her 2 dakikada bir paralel `ThreadPoolExecutor` ile tüm çevrimiçi switch'lerin CPU, RAM, sıcaklık, PoE ve Config Drift durumunu tarar, sonucu Redis'e (`cache:health_overview`) yazar. Bu sayede **Genel Bakış (Dashboard)** ve **Sağlık & Uyarılar** sayfaları SSH beklemeden **`<50 ms`** içinde açılır.
2. **Tek SSH Oturumu + 60 sn Port Önbelleği:** Bir switch'in detay sayfası açıldığında `get_ports_and_vlans()` fonksiyonu port durumu, PoE, MAC tablosu ve VLAN listesini **tek bir SSH oturumunda** okur ve 60 saniye Redis'te önbellekler (`cache:device_ports:{id}`). Port/VLAN değişikliğinde önbellek anında temizlenir; **Yenile** butonuna basıldığında `?refresh=true` ile switch'ten taze veri çekilir.
3. **Paralel Toplu İşlemler & Port Bulucu:** MAC/IP Port Bulucu, Tümünü Yenile (`POST /api/devices/refresh-all`) ve Toplu Konfigürasyon motoru `ThreadPoolExecutor` ile aynı anda birden fazla switch'e paralel bağlanır.
4. **Zamanlanmış Yedekleyici (`_scheduled_backup_loop`):** Sistem Ayarları'nda belirlenen saatte (ör. `02:00`) tüm çevrimiçi switch'lerin çalışan konfigürasyonunu otomatik yedekler, SHA-256 hash ile bir önceki yedekle karşılaştırır ve fark varsa Config Drift olarak işaretler.

---

## 6. 3 Katmanlı Denetim ve İzlenebilirlik

Sistemde gerçekleşen her olay 3 ayrı tabloda saklanır (ve yapılandırıldıysa SIEM Syslog sunucusuna anlık iletilir):
1. **Denetim Logları (`audit_logs`):** Kim, ne zaman, hangi IP'den, hangi cihazda ne değiştirdi? (Önceki/Sonraki durum JSON'u + engellenen yetkisiz denemeler).
2. **Giriş Logları (`auth_logs`):** Başarılı/başarısız tüm Yerel ve AD girişleri, 2FA OTP doğrulamaları ve Brute-Force kilitlemeleri.
3. **CLI Komut Logları (`command_logs`):** Cisco cihazlarına gönderilen her ham CLI komutu, switch'in döndürdüğü ham çıktı ve milisaniye cinsinden çalışma süresi.
