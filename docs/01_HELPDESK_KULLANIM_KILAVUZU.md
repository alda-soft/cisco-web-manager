# Cisco Web Manager — Helpdesk / L2 Operatör Kullanım Kılavuzu

Bu kılavuz, **Helpdesk / L2 Operatör** rolündeki teknik destek personelinin kurumsal Cisco kenar (access) switch'leri üzerinde güvenli, hızlı ve hatasız işlem yapabilmesi için hazırlanmıştır.

---

## 1. Yetki Sınırları ve Güvenlik Kuralları

Helpdesk hesabı, günlük saha operasyonlarını hızlandırırken kritik ağ altyapısını kazara kesintilere karşı koruyacak şekilde sınırlandırılmıştır:

| İşlem | Helpdesk Yetkisi | Açıklama |
| :--- | :---: | :--- |
| Yetkili **kenar (access)** switch'leri görüntüleme | ✅ Evet | Sadece yönetici tarafından atanan kenar switch'ler görünür |
| **Omurga / Core / `-BB`** switch'lere erişim | ❌ Hayır | Güvenlik politikası gereği kalıcı olarak gizli ve engellidir |
| Korumasız Access portta **VLAN / Açıklama / Aç-Kapat** | ✅ Evet | Dry-Run önizleme ve otomatik değişiklik öncesi yedekleme ile |
| Donan IP Telefon / Access Point için **PoE Reset** | ✅ Evet | Portu 3 sn güç kesip tekrar açar (korumasız portlarda) |
| **Korumalı Port** (Trunk, Uplink, Kritik Sunucu) düzenleme | ❌ Hayır | Sistem tarafından kilitlidir (mavi kalkan simgesi) |
| **Akıllı MAC / IP Port Bulucu** kullanımı | ✅ Evet | Yetkili switch'lerde MAC/IP/açıklamadan port tespiti |
| Konfigürasyon kaydetme (**Write Memory**) | ✅ Evet | Yapılan değişikliğin elektrik kesintisinde kaybolmaması için |
| VLAN oluşturma/silme, L3 Routing, BGP, Toplu İşlem, CLI Config | ❌ Hayır | Yalnızca Network Engineer (L3) ve Super Admin yetkisindedir |

> **Önemli Bilgi:** Yaptığınız her port değişikliği, kullanıcı adınız, IP adresiniz, saat bilgisi ve çalıştırılan Cisco komutlarıyla birlikte **Denetim & Loglar** kaydına işlenir.

---

## 2. Sisteme Giriş Yapma

1. Tarayıcınızdan uygulama adresini açın: **`https://netops.corp.local`** (veya **`https://<SUNUCU_IP>`**)  
   *(İlk açılışta dahili sertifika uyarısı çıkarsa **Gelişmiş → Devam Et** seçeneğine tıklayın.)*
2. Giriş ekranında üst sekmeden **`Active Directory (LDAP)`** seçeneğine tıklayın.
3. Kurumsal Windows/AD kullanıcı adınızı (ör. `ad.soyad`) ve AD şifrenizi girip **Güvenli Giriş Yap** butonuna basın.
4. Kurum politikası gereği **E-posta 2FA** açıksa e-posta adresinize gelen **6 haneli tek kullanımlık kodu** (5 dk geçerli) girerek doğrulamayı tamamlayın.

![Giriş Ekranı — Active Directory (LDAP)](images/01_giris_ekrani.png)

> **İlk Girişte Cihaz Göremiyorsanız:** Güvenlik gereği sisteme ilk kez giren AD Helpdesk kullanıcıları **0 cihaz yetkisi** ile açılır. Cihaz envanteriniz boş görünüyorsa sistem yöneticinizden sorumlu olduğunuz lokasyondaki kenar switch'lerin hesabınıza tanımlanmasını talep edin.

---

## 3. Genel Bakış (Dashboard) ve Arayüz

Giriş yaptıktan sonra açılan **Ağ Operasyon Merkezi** ekranında yalnızca yetkili olduğunuz switch'lerin özet durumunu görürsünüz:
- **Üst Kartlar:** Yetkili toplam cihaz sayısı, çevrimdışı cihazlar, korumalı port sayısı ve son 24 saatlik işlem özeti.
- **Lokasyon Bazlı Sağlık & CPU/RAM:** Sorumlu olduğunuz şube/bina switch'lerinin anlık sağlık durumu.
- **Sol Alt Panel:**
  - **Tema (Açık ↔ Koyu):** Göz yorgunluğunu azaltmak için tek tıkla koyu moda geçebilirsiniz.
  - **Oturum Süresi:** Hareketsizlik (Idle Timeout) geri sayımıdır; süre dolduğunda güvenlik gereği otomatik çıkış yapılır.

![Helpdesk Genel Bakış (Dashboard)](images/02_genel_bakis.png)

---

## 4. Cihaz Envanterinde Switch Bulma

Sol menüden **Cihaz Envanteri** sayfasına girin:
- Üstteki arama kutusundan **Hostname**, **IP adresi**, **model** veya **etiket** ile arama yapabilirsiniz.
- **Lokasyon** ve **Durum (`Online` / `Offline`)** filtrelerini kullanabilirsiniz.
- Tüm yetkili cihazların erişilebilirliğini anlık kontrol etmek için sağdaki **Tümünü Yenile** (veya lokasyon seçiliyse **Grubu Yenile**) butonuna tıklayabilirsiniz.
- İşlem yapmak istediğiniz switch'in satırındaki **Yönet** butonuna tıklayarak switch detay ekranına girin.

![Cihaz Envanteri](images/03_cihaz_envanteri.png)

---

## 5. İnteraktif Switch Ön Paneli ve Port Listesi

Switch detay ekranında cihazın fiziksel port düzenini birebir gösteren **İnteraktif Ön Panel** ve altında detaylı **Port Listesi** yer alır.

### Ön Panel Renk ve Simge Anlamları
- 🟢 **Yeşil (Up / Connected):** Porta aktif bir cihaz bağlı ve link ayakta.
- ⚫ **Gri (Down / Boş):** Port açık (`no shut`) ancak kablo takılı değil / cihaz kapalı.
- 🔴 **Kırmızı (Shutdown):** Port idari olarak kapatılmış (`shutdown`).
- 🟠 **Turuncu (Err-Disable):** Loop, Port-Security veya BPDU Guard nedeniyle switch portu kilitlemiş.
- ⚡ **Sarı Şimşek (PoE Aktif):** Port üzerinden IP telefon, kamera veya AP'ye enerji veriliyor (watt değeri tabloda görünür).
- 🛡️ **Mavi Kalkan (Korumalı Port):** Trunk/Uplink veya kritik sunucu portu — Helpdesk tarafından değiştirilemez.

![İnteraktif Switch Ön Paneli ve Port Listesi](images/04_switch_on_panel.png)

> **İpucu:** Switch port verileri hızlı açılış için 60 saniye önbellekte tutulur. Bir kabloyu yeni taktıysanız ve anlık durumu görmek istiyorsanız sağ üstteki **Yenile** butonuna tıklayarak switch'ten canlı veri çekebilirsiniz.

---

## 6. Port Düzenleme, Dry-Run Önizleme ve PoE Reset

Bir access portu düzenlemek için **ön paneldeki port karesine** veya **tablodaki `Yönet` butonuna** tıklayın:

### Adım Adım Port Değişikliği
1. **Port Açıklaması (Description):** Bağlı cihazı tanımlayan açıklayıcı bir isim yazın (ör. `PC-MUHASEBE-12`, `KART-OKUYUCU-GIRIS`).
2. **Access VLAN:** Açılır listeden cihazın geçmesi gereken VLAN'ı seçin.
3. **Port İdari Durumu:** Portu kapatmak için **Kapalı (`shutdown`)**, açmak için **Açık (`no shut`)** seçin.
4. **Write Memory:** Değişikliğin kalıcı olması için *"İşlem sonrası `write memory` çalıştır"* kutusunu işaretli bırakın.
5. **CLI Önizle (Dry-Run):** **Mutlaka önce bu butona basın!** Switch'e gönderilecek gerçek Cisco IOS komutları alt kutuda önizlenir.
6. **Değişiklikleri Uygula:** Komutlar doğruysa uygulayın. Sistem işlem öncesi otomatik yedek (`pre_change` snapshot) alır, komutları switch'e uygular ve sonucu ekranda gösterir.

![Port Düzenleme ve Dry-Run CLI Önizleme](images/05_port_duzenle_dryrun.png)

### Donan IP Telefon / Access Point / Kamera İçin PoE Reset
1. İlgili portu açın.
2. **`⚡ PoE Reset`** butonuna tıklayın ve onaylayın.
3. Switch ilgili portta `power inline never` → 3 saniye bekleme → `power inline auto` komutlarını otomatik uygulayarak uç cihazı yerinden kalkmadan yeniden başlatır.

### Korumalı Port Uyarısı Alırsanız
Kalkan simgeli (Trunk/Uplink/Kritik) bir portu düzenlemeye çalışırsanız sistem işlemi güvenlik gereği **engeller**. Gerçekten bu portta değişiklik gerekiyorsa **Network Engineer (L3)** ekibine talep açın.

---

## 7. Akıllı MAC / IP Port Bulucu (Port Finder)

Kullanıcı *"İnternetim yok"* dediğinde bilgisayarının, yazıcının veya IP telefonun hangi switch'in hangi portuna takılı olduğunu saniyeler içinde bulabilirsiniz:

1. Sol menüden **MAC / IP Port Bulucu** ekranını açın.
2. Arama kutusuna aşağıdakilerden herhangi birini yazıp **Portu Bul** butonuna basın:
   - **MAC Adresi** (herhangi bir formatta veya kısmi: `3c:7c:3f`, `3c-7c-3f-12-12-05`, `3c7c.3f12.1205`)
   - **IP Adresi** (ör. `10.10.10.45` — ARP tablosundan MAC'e eşleştirilip port bulunur)
   - **Port Açıklaması** (ör. `PRINTER`, `KART`, `MUHASEBE`)
3. Sistem varsayılan olarak Uplink/Trunk portlarını gizleyip doğrudan **uç cihazın takılı olduğu Access portu** listeler.
4. Bulunan karttaki **`Porta Git & Yönet →`** butonuna tıkladığınızda ilgili switch açılır ve doğrudan o portun düzenleme penceresi karşınıza gelir.

![Akıllı MAC / IP Port Bulucu](images/06_mac_ip_port_bulucu.png)

---

## 8. Sık Sorulan Sorular (SSS)

- **Aradığım switch listede neden yok?**
  - Ya **Omurga / Core / `-BB`** bir cihazdır (Helpdesk erişimine kapalıdır), ya da henüz hesabınızın **Cihaz Yetkisi** listesine eklenmemiştir.
- **Port değişikliği yaptım ama kullanıcı hala IP almıyor, ne yapmalıyım?**
  - Önce portun **Doğru VLAN**'da ve **Açık (`no shut`)** olduğundan emin olun, ardından **Yenile** butonuna basıp portun `connected` ve **Bağlı MAC** sütununda MAC adresi görünüp görünmediğini kontrol edin. Err-disable durumundaysa portu `Kapalı (shutdown)` → `Açık (no shut)` yaparak sıfırlayabilirsiniz.
- **Oturumum kendiliğinden kapandı, neden?**
  - Güvenlik politikası gereği belirli süre işlem yapılmadığında (varsayılan 30 dk) oturum otomatik sonlanır. Kurumsal AD bilgilerinizle yeniden giriş yapabilirsiniz.
