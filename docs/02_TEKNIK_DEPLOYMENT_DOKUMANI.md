# Cisco Web Manager — Teknik Kurulum, Deployment ve İşletim Dokümanı

Bu doküman, **Cisco Web Manager (v2.0)** platformunun Ubuntu Server üzerinde canlıya alınması, SSL/TLS sertifika yönetimi, sıfır veri kaybıyla güncellenmesi, yedekleme/geri dönüş ve operasyonel bakım süreçlerini kapsar.

---

## 1. Sunucu Gereksinimleri ve Mevcut Canlı Ortam

| Bileşen | Minimum | Önerilen (Canlı Ortam) |
| :--- | :--- | :--- |
| **İşletim Sistemi** | Ubuntu Server 22.04 / 24.04 LTS | **Ubuntu Server 26.04.1 LTS** (`amd64`) |
| **CPU** | 2 vCPU | 4 vCPU (paralel SSH taramaları için) |
| **RAM** | 4 GB | 8 GB |
| **Disk** | 40 GB SSD | 60+ GB SSD (config yedekleri + audit logları) |
| **Container Runtime** | Docker Engine + Docker Compose v2 | Resmi `docker-ce` + `docker-compose-plugin` |

### Örnek Canlı Kurulum Mimarisi
- **Sunucu Adı / IP:** `cwm-server` — `10.10.10.10` (Linux VM / Docker Host)
- **Uygulama Dizini:** `/opt/cisco-web-manager`
- **Web Erişimi:** `https://netops.corp.local` / `https://<SUNUCU_IP>` (HTTP `80` → HTTPS `443` kalıcı `301` yönlendirme)
- **Active Directory:** `ldaps://ad.corp.local:636` veya `ldap://10.10.1.10:389` (Domain: `corp.local`, Base DN: `DC=corp,DC=local`; yedek DC'ler: `10.10.1.11`, `10.10.1.12`)

---

## 2. Ağ & Güvenlik Duvarı (Firewall) Matrisi

| Kaynak | Hedef | Port / Protokol | Amaç |
| :--- | :--- | :--- | :--- |
| BT / Helpdesk Kullanıcıları | `<SUNUCU_IP>` (Nginx) | `443/tcp` (ve `80/tcp` → 443) | Web arayüzü (HTTPS) |
| Sistem Yöneticisi | `<SUNUCU_IP>` | `22/tcp` | SSH / SCP sunucu yönetimi |
| `<SUNUCU_IP>` (Backend) | Cisco Switch / Router'lar | `22/tcp` | Netmiko SSH cihaz yönetimi |
| `<SUNUCU_IP>` (Backend) | Active Directory DC (`10.10.1.10`) | `389/tcp` veya `636/tcp` | LDAP / LDAPS kimlik doğrulama |
| `<SUNUCU_IP>` (Backend) | Kurumsal RADIUS (NPS / ISE / FortiAuth) | `1812/udp` | RADIUS + 2FA (`Access-Challenge`) kimlik doğrulama |
| `<SUNUCU_IP>` (Backend) | Kurumsal SMTP Sunucusu | `587/tcp`, `465/tcp` veya `25/tcp` | 2FA OTP ve uyarı e-postaları |
| `<SUNUCU_IP>` (Backend) | SIEM / Syslog Sunucusu | `514/udp` veya `514/tcp` | Anlık log aktarımı (opsiyonel) |
| `<SUNUCU_IP>` (Backend) | Teams / Slack Webhook | `443/tcp` (Outbound) | Sağlık / Config Drift bildirimleri |

> **İzolasyon Notu:** `docker-compose.yml` üzerinde `cwm-backend` (8000), `cwm-postgres` (5432) ve `cwm-redis` (6379) portları **host dışına açık değildir** — yalnızca Docker iç ağında birbirleriyle konuşurlar. Dışarıdan yalnızca Nginx (`80` ve `443`) erişilebilir.

---

## 3. Konteyner Topolojisi (`docker-compose.yml`)

| Konteyner Adı | İmaj | Görevi | Kalıcı Veri (Volume) |
| :--- | :--- | :--- | :--- |
| `cwm-frontend` | `nginx:1.27-alpine` + React 18 build | Statik SPA servis + HTTPS TLS sonlandırma + `/api/` reverse proxy (`180s` timeout) | `./certs:/etc/nginx/certs:ro` |
| `cwm-backend` | `python:3.13-slim` + FastAPI + Uvicorn | REST API, Netmiko SSH motoru, RBAC, arka plan sağlık & yedekleme görevleri | — (durumsuz) |
| `cwm-postgres` | `postgres:16-alpine` | Kullanıcılar, cihazlar, şifreli Vault, korumalı portlar, yedekler, loglar | `pg_data` |
| `cwm-redis` | `redis:7-alpine` (`appendonly yes`, `requirepass` = `REDIS_PASSWORD`) | Oturumlar (Idle Timeout), 2FA OTP'ler, cihaz kilitleri, sağlık & port önbellekleri | `redis_data` |

---

## 4. Sıfırdan Kurulum Adımları (Yeni Ubuntu Sunucu)

### Adım 1: Dağıtım Paketini Sunucuya Gönderme
```powershell
scp -o StrictHostKeyChecking=accept-new ".\deploy\cisco-web-manager-deploy.tar.gz" cwm-admin@10.10.10.10:~/
```

### Adım 2: Çıkarma ve Otomatik Kurulum Scriptini Çalıştırma
```bash
sudo mkdir -p /opt/cisco-web-manager
sudo tar -xzf ~/cisco-web-manager-deploy.tar.gz -C /opt/cisco-web-manager
sudo bash /opt/cisco-web-manager/deploy/ubuntu-setup.sh
```

`deploy/ubuntu-setup.sh` scripti idempotent (tekrar çalıştırılabilir) olarak şu adımları otomatik tamamlar:
1. Saat dilimini `Europe/Istanbul` olarak ayarlar.
2. Resmi Docker deposunu ekleyip `docker-ce`, `docker-buildx-plugin`, `docker-compose-plugin` kurar.
3. `/opt/cisco-web-manager/certs/` içine 10 yıllık Self-Signed SSL sertifikası (`server.crt`, `server.key`) üretir (mevcutsa dokunmaz).
4. `/opt/cisco-web-manager/.env` yoksa kriptografik olarak güvenli rastgele **`POSTGRES_PASSWORD`**, **`JWT_SECRET_KEY`**, **`VAULT_MASTER_KEY`** (32-byte Fernet), **`REDIS_PASSWORD`** (64 hex) ve ilk **`admin` şifresini** üretip `chmod 600` ile korur. Mevcut `.env` korunur; yalnızca `REDIS_PASSWORD` eksik veya geçersizse eklenir. `VAULT_MASTER_KEY` terminale yazdırılmaz; `.env` içinden yedekleyin.
5. UFW'ye `22`, `80`, `443` izin kurallarını ekler; UFW'yi yalnızca zaten aktifse, `ENABLE_UFW=yes` verilmişse veya etkileşimli onay alınırsa etkinleştirir. Ardından `docker compose up -d --build` ile tüm yığını ayağa kaldırır.

---

## 5. Kritik Ortam Değişkenleri (`/opt/cisco-web-manager/.env`)

| Değişken | Açıklama |
| :--- | :--- |
| `ENVIRONMENT=production` | `development` dışındaki her değer production kabul edilir: Swagger `/docs` ve `/redoc` kapalıdır, startup guard zorunludur (zayıf/yer tutucu secret ile backend başlamaz) |
| `SEED_DEMO_DATA=false` | Production'da zorunludur; `true` ise backend başlamaz. Daha önce demo verisiyle çalışmış sistemlerde demo kullanıcılarını (`neteng`, `helpdesk`, `auditor`, `admin2fa`) pasifleştirin |
| `JWT_SECRET_KEY` | JWT oturum imzalama anahtarı (64 hex karakter) |
| `VAULT_MASTER_KEY` | **KRİTİK!** Credential Vault (Fernet AES) ana şifreleme anahtarı. Kaybolursa veritabanındaki şifreli Cisco SSH parolaları geri çözülemez! **Mutlaka kurum içi şifre kasasında (KeePass / Vault) yedeklenmelidir.** |
| `POSTGRES_PASSWORD` | `cwm_user` veritabanı parolası |
| `REDIS_PASSWORD` | Redis parolası (zorunlu, yalnızca hex; `REDIS_URL` içinde kullanılır) |
| `VAULT_MASTER_KEY_OLD` | Anahtar rotasyonu sırasında eski vault anahtarı (normalde boş) |
| `SSH_HOST_KEY_POLICY` | `tofu` (varsayılan; ilk bağlantıda SSH host key sabitlenir), `strict` (bilinmeyen anahtar reddedilir; önce `tofu` ile öğrenin), `off` |
| `ENABLE_UFW` | Kurulum scriptinde `yes` ise UFW etkileşimsiz etkinleştirilir |
| `CORS_ORIGINS` | İzin verilen web origin adresleri (örn. `https://10.10.10.10,https://netops.corp.local`) |

---

## 6. Sıfır Veri Kaybı ile Güncelleme Prosedürü

Dağıtım paketi (`cisco-web-manager-deploy.tar.gz`) içine `.env`, `certs/` ve veritabanı dosyaları **dahil edilmez**. Ayrıca yeni özelliklerin veritabanı tabloları ayrı tablo olarak eklendiğinden mevcut PostgreSQL verileri (`devices`, `users`, `credential_profiles`, `config_backups`, `audit_logs`) hiç bozulmaz. Yeni `ssh_host_keys` tablosu açılışta otomatik oluşturulur; yeni config yedekleri `VAULT_MASTER_KEY` ile şifreli (`enc:v1:` önekiyle) saklanır, eski düz metin yedekler okunmaya devam eder.

### 1. Yeni Paketi Gönderin (Yönetici Makinesinden)
```powershell
scp -o StrictHostKeyChecking=accept-new ".\deploy\cisco-web-manager-deploy.tar.gz" cwm-admin@10.10.10.10:~/
```

### 2. Yedek Alıp Yığını Güncelleyin (Ubuntu SSH)
```bash
# 1) Güncelleme öncesi anlık PostgreSQL yedeği al
sudo docker exec cwm-postgres pg_dump -U cwm_user cisco_web_manager > ~/cwm_backup_$(date +%Y%m%d_%H%M).sql

# 2) Yeni kaynak kodları çıkar (.env ve certs/ etkilenmez)
sudo tar -xzf ~/cisco-web-manager-deploy.tar.gz -C /opt/cisco-web-manager

# 3) Eksikse REDIS_PASSWORD ekleyin (zorunlu; yalnızca hex)
sudo grep -Eq '^REDIS_PASSWORD=[0-9a-fA-F]{32,}$' /opt/cisco-web-manager/.env || echo "REDIS_PASSWORD=$(python3 -c 'import secrets;print(secrets.token_hex(32))')" | sudo tee -a /opt/cisco-web-manager/.env >/dev/null

# 4) Tüm yığını güncelleyin (yapılandırması değişen postgres/redis kısa süreli yeniden başlatılır; veriler korunur)
cd /opt/cisco-web-manager && sudo docker compose up -d --build
```

---

## 7. Kurumsal SSL Sertifikası Değişimi (HTTPS 443)

Kurumunuzun resmi CA / Wildcard SSL sertifikası temin edildiğinde:

```bash
# Sertifika zinciri (fullchain) ve özel anahtarı kopyalayın:
sudo cp kurumsal_fullchain.crt /opt/cisco-web-manager/certs/server.crt
sudo cp kurumsal_private.key /opt/cisco-web-manager/certs/server.key
sudo chmod 644 /opt/cisco-web-manager/certs/server.crt
sudo chmod 600 /opt/cisco-web-manager/certs/server.key
# nginx konteyneri DAC_OVERRIDE yetkisi olmadan çalışır; dosyalar root'a ait olmalıdır:
sudo chown root:root /opt/cisco-web-manager/certs/server.crt /opt/cisco-web-manager/certs/server.key

# Eğer alan adı değiştiyse .env içindeki CORS_ORIGINS satırına yeni HTTPS domain'i ekleyin:
# CORS_ORIGINS=https://10.10.10.10,https://netops.corp.local

cd /opt/cisco-web-manager && sudo docker compose restart frontend backend
```

---

## 8. Veritabanı Yedekleme ve Geri Dönüş (Backup & Restore)

### Günlük Otomatik PostgreSQL Yedekleme (Cron Önerisi)
Ubuntu'da `sudo crontab -e` ile her gece `03:00`'te 14 günlük otomatik yedek tutabilirsiniz:
```cron
0 3 * * * docker exec cwm-postgres pg_dump -U cwm_user cisco_web_manager | gzip > /var/backups/cwm_pg_$(date +\%Y\%m\%d).sql.gz && find /var/backups -name "cwm_pg_*.sql.gz" -mtime +14 -delete
```

### Yedekten Geri Dönüş (Restore)
```bash
# .sql yedeğinden geri yükleme:
cat ~/cwm_backup_20261208.sql | sudo docker exec -i cwm-postgres psql -U cwm_user -d cisco_web_manager
```
> **Hatırlatma:** Farklı bir sunucuda geri dönüş yaparken eski sunucudaki **`VAULT_MASTER_KEY`** değerini yeni `.env` dosyasına koymanız gerekir; aksi halde şifreli switch parolaları ve şifreli config yedekleri çözülemez.

---

## 9. Günlük İzleme ve Sorun Giderme Komutları

```bash
# Tüm konteynerlerin sağlık durumu
cd /opt/cisco-web-manager && sudo docker compose ps

# Canlı log takibi (backend + nginx)
cd /opt/cisco-web-manager && sudo docker compose logs -f --tail=100 backend frontend

# Backend sağlık API testi (sunucu içinden)
sudo docker exec cwm-backend python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/api/health').read().decode())"

# AD / SMTP / Switch port erişim testi (konteyner içinden)
sudo docker exec cwm-backend bash -c '(timeout 2 bash -c "echo >/dev/tcp/10.10.1.10/389") && echo "AD 389 ACIK" || echo "AD 389 KAPALI"'

# Acil durumda .env içindeki ilk admin şifresini görme
sudo cat /opt/cisco-web-manager/.env
```

### Sık Karşılaşılan Durumlar
- **AD bağlantı hatası:** `ldap://` URL'lerinde parola gönderilmeden önce StartTLS zorunludur; DC'de geçerli bir sunucu sertifikası gerekir (LDAPS veya StartTLS). Sertifika doğrulama (`verify_cert`) varsayılan olarak açıktır. Testi mutlaka bir test kullanıcısı ile yapın; yalnızca TCP testi başarılı olsa bile giriş başarısız olabilir.
- **SSH host key değişti hatası:** Cihaz bilerek değiştirildiyse veya yeniden anahtarlandıysa Cihazlar ekranındaki **SSH host key sıfırla** işlemiyle (API: `DELETE /api/devices/{id}/host-key`) kayıtlı anahtarı sıfırlayın. Beklenmeyen bir değişiklik araya girme (MITM) belirtisi olabilir.
- **RADIUS girişleri reddediliyor:** Sunucu `Message-Authenticator` göndermelidir (Blast-RADIUS koruması); eski FreeRADIUS / yamasız NPS sürümlerini güncelleyin.
- **2FA e-postası gitmiyor:** SMTP TLS sertifikası doğrulanır; kurum içi CA kullanılıyorsa CA sertifikasını backend'e tanıtmanız gerekir (bkz. `docker-compose.yml` içindeki `SSL_CERT_FILE` notu).
- **Webhook kaydedilemiyor:** Webhook adresleri `https://` olmalıdır.
- **Eski Cisco 2960X / IOS 15.x SSH bağlantı hatası:** Cihaz kaydında **"Legacy SSH algoritmalarını etkinleştir"** seçeneğini işaretleyin (backend konteyneri Legacy SHA1 KEX / `ssh-rsa` destekli `paramiko 3.5.x` ile derlenmiştir).
- **Güncelleme sonrası tarayıcıda eski arayüz görünmesi:** Tarayıcıda **Ctrl + Shift + R** (hard refresh) yaparak Nginx önbelleğini temizleyin.
