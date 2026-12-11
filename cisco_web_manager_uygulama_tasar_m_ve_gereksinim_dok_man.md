# Cisco Web Manager - Uygulama Tasarım ve Gereksinim Dokümanı (PRD)

## 1. Proje Özeti
**Cisco Web Manager**, kurum içi Cisco ağ cihazlarının (Switch, Router vb.) merkezi bir web arayüzü üzerinden güvenli, yetki bazlı ve denetlenebilir bir şekilde yönetilmesini sağlayan bir ağ otomasyon ve yönetim platformudur. Karmaşık CLI (Command Line Interface) komutlarını kullanıcı dostu bir arayüze taşıyarak insan hatasını minimize etmeyi ve operasyonel hızı artırmayı hedefler.

---

## 2. Kimlik Doğrulama ve Güvenlik (Authentication & Security)

### 2.1. Giriş Ekranı (Login)
* Modern, sade ve responsive giriş arayüzü.
* Kullanıcı adı, şifre ve giriş yöntemi seçimi (Lokal veya Active Directory).
* Brute-force koruması (Örn: 5 başarısız denemede 15 dakika hesap kilitleme).
* Oturum zaman aşımı (Idle Timeout - örn. 30 dakika işlem yapılmazsa otomatik çıkış).

### 2.2. Kimlik Doğrulama Yöntemleri
* **Lokal Admin Girişi:** Veritabanında şifrelenmiş (bcrypt/Argon2) olarak tutulan yerel kullanıcılar. AD bağlantısı koptuğunda acil durum erişimi ("Break-glass admin") sağlar.
* **Active Directory (AD) Entegrasyonu:** LDAP / LDAPS üzerinden kurumsal kullanıcı doğrulaması.
  * *AD Grup Eşleştirme:* Belirli AD güvenlik gruplarının (örn. `SG_NetAdmins`, `SG_Helpdesk`) uygulamadaki rollere otomatik atanması.
* **2FA (İki Faktörlü Doğrulama - E-posta):**
  * Sistem genelinde zorunlu veya kullanıcı/rol bazlı opsiyonel olarak açılıp kapatılabilir.
  * Giriş aşamasında kullanıcının kayıtlı e-posta adresine tek kullanımlık, 5 dakika geçerli 6 haneli doğrulama kodu (OTP) gönderimi.

### 2.3. Cihaz Kimlik Bilgileri Güvenliği (Credential Vault)
* Cisco cihazlarının SSH/Enable şifreleri veritabanında **kesinlikle düz metin (plain-text) olarak tutulmaz**.
* AES-256 veya HashiCorp Vault / Fernet benzeri güçlü şifreleme yöntemleri ile saklanır.

---

## 3. Rol Tabanlı Erişim Kontrolü (RBAC)

Sistemde esnek ve granüler bir yetkilendirme yapısı bulunacaktır. Önerilen varsayılan roller:

| Rol Adı | Açıklama | Yetki Kapsamı |
| :--- | :--- | :--- |
| **Super Admin** | Tam yetkili sistem yöneticisi | Tüm cihaz ayarları, kullanıcı/rol yönetimi, AD/SMTP ayarları, log yapılandırması, cihaz ekleme/silme, tüm ağ konfigürasyonları. |
| **Network Engineer (L3)** | İleri düzey ağ yöneticisi | Routing (Static, OSPF, BGP, EIGRP), ACL, NAT, VLAN oluşturma/silme, Trunk/EtherChannel, cihaz yedekleme/geri yükleme, CLI erişimi. *(Sistem ayarlarını değiştiremez)* |
| **Helpdesk / L2 Operator** | Günlük operasyon ekibi | Sadece belirli portlarda VLAN değiştirme (Access port), Port Description güncelleme, Port açma/kapatma (`shut`/`no shut`), PoE resetleme, MAC adresi arama. *(Uplink/Trunk portlara dokunamaz)* |
| **Read-Only / Auditor** | Denetçi / İzleyici | Sadece okuma yetkisi. Cihaz durumlarını, port özetlerini, çalışan konfigürasyonları (şifreler maskelenmiş olarak) ve sistem loglarını görüntüleyebilir. |

* **Özel Kısıtlama (Port Koruma):** Helpdesk rolündeki kullanıcıların yanlışlıkla Uplink, Trunk veya kritik sunucu portlarını kapatmasını önlemek için **"Korumalı Port (Protected Port)"** etiketleme özelliği.

---

## 4. Cisco Cihaz Envanter Yönetimi

Cihazların merkezi olarak listelendiği ve yönetildiği ana modüldür.

* **Cihaz Listesi Görünümü:**
  * Tablo formatında; Cihaz Adı (Hostname), IP Adresi, Model, IOS Sürümü, Lokasyon/Grup, Bağlantı Durumu (Online/Offline - yeşil/kırmızı ikon), Son Yedekleme Tarihi.
  * Hızlı arama, lokasyona veya modele göre filtreleme.
* **Cihaz Ekleme / Düzenleme:**
  * IP Adresi / FQDN, SSH Portu (varsayılan 22), Cihaz Tipi (`cisco_ios`, `cisco_xe`, `cisco_nxos`), Kimlik Bilgileri (veya önceden tanımlı Credential Profile seçimi), Lokasyon/Etiket.
  * **"Bağlantıyı Test Et"** butonu ile kaydetmeden önce SSH erişilebilirliğini doğrulama.
* **Toplu Cihaz İçe/Dışa Aktarma:** CSV/Excel formatında toplu cihaz yükleme ve envanter raporu alma.

---

## 5. Loglama ve Denetim (Logging & Auditing)

Güvenlik ve geriye dönük izlenebilirlik için 3 katmanlı loglama yapısı:

1. **Kullanıcı İşlem Logları (Audit Logs):**
   * *Kim, ne zaman, hangi IP'den, hangi cihazda, hangi değişikliği yaptı?*
   * Değişiklik öncesi ve sonrası değerlerin kaydedilmesi (Örn: `Gi1/0/12 VLAN 10 -> VLAN 20 değiştirildi`).
2. **Erişim Logları (Auth Logs):**
   * Başarılı/başarısız girişler, 2FA doğrulama sonuçları, AD bağlantı hataları.
3. **Cihaz İletişim Logları (Command Logs):**
   * Arka planda Cisco cihazına gönderilen ham CLI komutları ve cihazın döndürdüğü çıktılar.
* **Dışa Aktarma & Entegrasyon:** Logların CSV/JSON olarak indirilebilmesi ve kurumsal SIEM sistemlerine (Graylog, Splunk, QRadar) **Syslog** üzerinden anlık aktarılabilmesi.

---

## 6. Önerilen Ekstra Özellikler (Katma Değerli Modüller)

Uygulamayı basit bir arayüzden profesyonel bir ağ yönetim platformuna dönüştürecek öneriler:

### 6.1. Otomatik Konfigürasyon Yedekleme ve Karşılaştırma (Config Backup & Diff)
* Cihazların `running-config` dosyalarının zamanlanmış görevlerle (örn. her gece 02:00) otomatik yedeklenmesi.
* **Diff Görüntüleyici:** İki farklı tarihteki konfigürasyonun yan yana karşılaştırılıp eklenen/silinen satırların renkli olarak gösterilmesi.
* **Otomatik `write memory`:** Arayüzden yapılan her başarılı değişiklik sonrası konfigürasyonun otomatik kaydedilmesi (opsiyonel).

### 6.2. Akıllı MAC / IP Adresi Bulucu (Port Finder)
* Helpdesk ekibinin bir cihazın MAC veya IP adresini yazarak ağdaki hangi switch'in hangi portuna bağlı olduğunu saniyeler içinde bulabilmesi.

### 6.3. Toplu İşlem Motoru (Bulk Operations)
* Birden fazla switch'te aynı anda yeni bir VLAN oluşturma, NTP/Syslog sunucusu güncelleme veya standart bir banner/SNMP ayarı gönderme.

### 6.4. Görsel Switch Paneli (Interactive Port Map)
* Cihaz detayına girildiğinde switch'in ön yüzündeki portların görsel olarak çizilmesi (Yeşil: Up, Gri: Down, Sarı: Err-disable, Şimşek ikonu: PoE aktif). Portun üzerine tıklandığında hızlıca VLAN/Description değiştirme penceresinin açılması.

### 6.5. Değişiklik Önizleme (Dry-Run) ve Geri Alma
* Kritik bir işlem (örn. Routing değişikliği) uygulanmadan önce cihaza gönderilecek CLI komutlarının kullanıcıya önizleme olarak gösterilmesi ve onay alınması.

### 6.6. Dashboard ve Sağlık İzleme
* Ana sayfada özet kartlar: Toplam Cihaz, Çevrimdışı Cihazlar, Son 24 Saatte Yapılan Değişiklikler, CPU/RAM kullanımı yüksek cihazlar (SNMP veya SSH ile periyodik kontrol).

### 6.7. Bildirim Sistemi (Alerting)
* Kritik bir cihaz ulaşılamaz olduğunda veya yetkisiz bir konfigürasyon değişikliği algılandığında E-posta, Microsoft Teams veya Slack üzerinden bildirim gönderme.

---

## 7. Önerilen Teknoloji Yığını (Tech Stack)

Bu uygulamanın hızlı, güvenli ve sürdürülebilir olması için önerilen mimari:

* **Backend:** Python (**FastAPI** veya **Django**). *Python, ağ otomasyonu kütüphaneleri açısından rakipsizdir.*
* **Ağ Otomasyon Kütüphaneleri:**
  * **Netmiko / Nornir:** Çoklu SSH bağlantıları ve hızlı komut yürütme.
  * **TextFSM / NTC-Templates:** Cisco CLI çıktılarının yapısal JSON verisine dönüştürülmesi.
  * **RESTCONF / NETCONF:** Yeni nesil Cisco IOS-XE cihazlar için API tabanlı yönetim.
* **Frontend:** React.js, Vue.js veya Next.js + Tailwind CSS (Modern ve hızlı arayüz).
* **Veritabanı:** PostgreSQL (İlişkisel veriler ve loglar için) + Redis (2FA kodları, oturum yönetimi ve arka plan görev kuyruğu için).
* **Arka Plan Görevleri:** Celery (Zamanlanmış yedeklemeler ve toplu cihaz işlemleri için).
* **Dağıtım (Deployment):** Docker & Docker Compose (Tek komutla kurulum ve kolay güncelleme).

---

## 8. Önerilen Geliştirme Yol Haritası (Roadmap)

* **Faz 1 (MVP - Temel Sürüm):**
  * Lokal + AD Giriş ve Email 2FA.
  * RBAC (Admin, Helpdesk, Read-Only).
  * Cihaz ekleme, listeleme ve şifreli saklama.
  * Temel Port Yönetimi (VLAN, Description, Shut/No Shut).
  * Temel Audit Loglama.
* **Faz 2 (Operasyonel Güçlendirme):**
  * Görsel Switch Port Haritası.
  * Otomatik Config Yedekleme ve Diff karşılaştırma.
  * MAC/IP Port Bulucu.
  * L3 Routing ve VLAN yönetim ekranları.
* **Faz 3 (Kurumsal Özellikler):**
  * Toplu İşlem (Bulk) motoru.
  * Syslog/SIEM entegrasyonu.
  * Dashboard, SNMP sağlık izleme ve Teams/Slack bildirimleri.