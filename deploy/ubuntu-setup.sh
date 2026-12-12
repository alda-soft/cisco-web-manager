#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Cisco Web Manager — Ubuntu Server (22.04 / 24.04) Otomatik Kurulum Scripti
# Kullanım: sudo bash deploy/ubuntu-setup.sh
# ==============================================================================

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$APP_DIR"

echo "================================================================"
echo " Cisco Web Manager — Ubuntu Server Canlı Ortam Kurulumu"
echo " Dizin: $APP_DIR"
echo "================================================================"

if [[ $EUID -ne 0 ]]; then
  echo "[HATA] Bu script root veya sudo ile çalıştırılmalıdır:"
  echo "       sudo bash deploy/ubuntu-setup.sh"
  exit 1
fi

# 1. Temel paketler ve saat dilimi
echo ""
echo "[1/5] Sistem paketleri ve saat dilimi (Europe/Istanbul) ayarlanıyor..."
timedatectl set-timezone Europe/Istanbul || true
apt-get update -y
apt-get install -y ca-certificates curl gnupg openssl python3 ufw

# 2. Docker Engine + Docker Compose v2 kurulumu
echo ""
echo "[2/5] Docker Engine & Docker Compose kontrol ediliyor..."
if ! command -v docker >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo \
    "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu \
    $(. /etc/os-release && echo "${VERSION_CODENAME}") stable" | \
    tee /etc/apt/sources.list.d/docker.list >/dev/null
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  systemctl enable --now docker
  echo " -> Docker başarıyla kuruldu."
else
  echo " -> Docker zaten kurulu: $(docker --version)"
fi

# 3. Sunucu IP tespiti & Self-Signed SSL Sertifikası (443)
echo ""
echo "[3/5] HTTPS (443) SSL sertifikası hazırlanıyor..."
# Bundan sonra oluşturulan dosyalar (.env, TLS anahtarı) başkaları tarafından okunamasın
# (apt/Docker kurulumu umask'ten etkilenmesin diye burada ayarlanır)
umask 077
SERVER_IP="$(hostname -I | awk '{print $1}')"
SERVER_HOST="$(hostname -f 2>/dev/null || hostname)"
mkdir -p "$APP_DIR/certs"

if [[ ! -f "$APP_DIR/certs/server.crt" || ! -f "$APP_DIR/certs/server.key" ]]; then
  openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
    -keyout "$APP_DIR/certs/server.key" \
    -out "$APP_DIR/certs/server.crt" \
    -subj "/C=TR/ST=Istanbul/L=Istanbul/O=Kurum NetOps/CN=${SERVER_HOST}" \
    -addext "subjectAltName=IP:${SERVER_IP},DNS:${SERVER_HOST},DNS:localhost"
  chmod 600 "$APP_DIR/certs/server.key"
  chmod 644 "$APP_DIR/certs/server.crt"
  echo " -> Self-Signed SSL sertifikası oluşturuldu (certs/server.crt & certs/server.key)."
  echo " -> İleride kurumsal SSL geldiğinde bu 2 dosyayı değiştirip 'docker compose restart frontend' demeniz yeterlidir."
else
  echo " -> Mevcut SSL sertifikası bulundu (certs/server.crt), korunuyor."
fi

# 4. .env dosyasının güvenli rastgele anahtarlarla oluşturulması
echo ""
echo "[4/5] Canlı ortam .env yapılandırması kontrol ediliyor..."
if [[ ! -f "$APP_DIR/.env" ]]; then
  PG_PASS="$(python3 -c 'import secrets, string; a=string.ascii_letters+string.digits; print("".join(secrets.choice(a) for _ in range(28)))')"
  JWT_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  VAULT_KEY="$(python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"
  REDIS_PASS="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  ADMIN_PASS="$(python3 -c 'import secrets, string; a=string.ascii_letters+string.digits+"!@#%"; print("Cwm!"+"".join(secrets.choice(a) for _ in range(14)))')"

  cat > "$APP_DIR/.env" <<EOF
ENVIRONMENT=production
SEED_DEMO_DATA=false

INIT_ADMIN_USERNAME=admin
INIT_ADMIN_PASSWORD=${ADMIN_PASS}
INIT_ADMIN_EMAIL=netops@kurum.local

CORS_ORIGINS=https://${SERVER_IP},https://${SERVER_HOST}

POSTGRES_PASSWORD=${PG_PASS}
JWT_SECRET_KEY=${JWT_KEY}
VAULT_MASTER_KEY=${VAULT_KEY}
VAULT_MASTER_KEY_OLD=
REDIS_PASSWORD=${REDIS_PASS}
SSH_HOST_KEY_POLICY=tofu
EOF
  chmod 600 "$APP_DIR/.env"
  echo " -> .env dosyası rastgele güçlü anahtarlarla oluşturuldu!"
  echo ""
  echo " ================================================================"
  echo "  ÖNEMLİ — İLK GİRİŞ BİLGİLERİ VE VAULT ANAHTARI (KAYDEDİN!)"
  echo " ================================================================"
  echo "  Web Adresi       : https://${SERVER_IP}"
  echo "  Kullanıcı Adı    : admin"
  echo "  İlk Şifre        : ${ADMIN_PASS}"
  echo "  (İlk şifreyi ilk girişten sonra MUTLAKA değiştirin; bu şifre hiçbir log dosyasına yazılmaz.)"
  echo "  VAULT_MASTER_KEY : $APP_DIR/.env içinde saklanır (terminale yazdırılmaz)."
  echo "                     Bu anahtarı güvenli bir yere YEDEKLEYİN; kaybolursa şifreli"
  echo "                     switch parolaları çözülemez."
  echo " ================================================================"
else
  echo " -> Mevcut .env dosyası bulundu, üzerine yazılmadı."
  # Eski kurulumlar: REDIS_PASSWORD yok / boş / yer tutucu ise (>=32 hex karakter değilse; URL'ye gömüldüğü için
  # yalnızca hex kabul edilir) satır silinip yeniden üretilir; diğer değerlere dokunulmaz.
  if ! grep -Eq '^REDIS_PASSWORD=[0-9A-Fa-f]{32,}[[:space:]]*$' "$APP_DIR/.env"; then
    REDIS_PASS="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
    sed -i '/^REDIS_PASSWORD=/d' "$APP_DIR/.env"
    [[ -s "$APP_DIR/.env" && -n "$(tail -c1 "$APP_DIR/.env")" ]] && echo >> "$APP_DIR/.env"
    echo "REDIS_PASSWORD=${REDIS_PASS}" >> "$APP_DIR/.env"
    echo " -> .env dosyasında REDIS_PASSWORD eksik/geçersizdi; yeni hex değer yazıldı (diğer değerler değiştirilmedi)."
  fi
  chmod 600 "$APP_DIR/.env"
fi

# 5. Güvenlik Duvarı (UFW) & Docker Compose Başlatma
echo ""
echo "[5/5] UFW kuralları (22, 80, 443) ve konteynerler başlatılıyor..."
ufw allow OpenSSH >/dev/null 2>&1 || ufw allow 22/tcp >/dev/null 2>&1 || true
ufw allow 80/tcp >/dev/null 2>&1 || true
ufw allow 443/tcp >/dev/null 2>&1 || true
# UFW körlemesine etkinleştirilmez (SSH oturumu kopabilir). Yalnızca zaten aktifse veya
# ENABLE_UFW=yes verilmişse / onay istemine "e" yanıtı verilirse etkinleştirilir.
if ufw status 2>/dev/null | grep -q "^Status: active"; then
  echo " -> UFW zaten aktif, kurallar eklendi."
elif [[ "${ENABLE_UFW:-}" == "yes" ]]; then
  ufw --force enable >/dev/null 2>&1 || true
  echo " -> UFW etkinleştirildi (ENABLE_UFW=yes)."
elif [[ -t 0 ]]; then
  read -r -p " UFW şu an kapalı. 22/80/443 izin kurallarıyla etkinleştirilsin mi? [e/H] " UFW_ANS || UFW_ANS=""
  if [[ "$UFW_ANS" =~ ^[eEyY]$ ]]; then
    ufw --force enable >/dev/null 2>&1 || true
    echo " -> UFW etkinleştirildi."
  else
    echo " -> UFW etkinleştirilmedi (kurallar eklendi; sonra 'ufw enable' ile açabilirsiniz)."
  fi
else
  echo " -> UFW kapalı ve etkileşimli terminal yok; etkinleştirilmedi (ENABLE_UFW=yes ile açılabilir)."
fi

docker compose up -d --build

echo ""
echo "================================================================"
echo " KURULUM TAMAMLANDI!"
echo " Tarayıcıdan erişim : https://${SERVER_IP}"
echo " Durum kontrolü     : docker compose ps"
echo " Log takibi         : docker compose logs -f backend frontend"
echo "================================================================"
