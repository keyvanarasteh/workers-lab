# Karar Atölyesi · WPT-09

**MYO062 İleri Sızma Testi** · Tuğba Soğanlı · [@niltuvba-dotcom](https://github.com/niltuvba-dotcom) · [Rezervasyon #139](https://github.com/keyvanarasteh/workers-lab/pull/139)

Birileri yeni bir hesaba ödeme yapılmasını isterse ilk adımın ne olur? Ekip, gerçek bir posta veya giriş sayfası açmadan bu kararı prova eder. Her seçimden sonra bot güvenli adımın gerekçesini açıklar. Eğitmen, sonuçları inceleyip bir sonraki çalışmanın ilk kartını belirler.

[Workers botu](https://t.me/myo062_karar_atolyesi_bot) · [Mini App](https://workers-lab-karar-atolyesi.ninisko.workers.dev/tg/app/) · Yerel Telegram test botu `@myo062_karar_test_bot` yalnız yapılandırılan test hesabına yanıt verir.

## Kullanım

| Komut | Sonuç |
|---|---|
| `/start`, `/help`, `/ping` | Başlangıç, komutlar ve bağlantı kontrolü |
| `/scenarios` | Özel sohbette bir vaka ve ardından üç seçenekten biri seçilir. Tüm senaryolara dönülebilir. |
| `/app` | Telegram içinden altı kartlık Mini App'i açar. Sonunda güvenli seçim sayısı ve tekrar konuları görünür. Yerel tgcloud çalıştırıcısı sohbet akışına yönlendirir. |
| `/build mfa finans` | Yönetici, özel sohbetten ilk kartı oluşturur. Finans ekibinde ay kapanışı sırasında gelen onay isteği gibi 24 farklı birleşim mümkündür. |
| `/readiness` | Yalnız yöneticinin özel sohbetinde son 30 UTC gününün doğru karar sayısı, oranı ve en çok zorlanılan konu gösterilir. |
| `/remind_team 1` | Yetkili yönetici bu sohbet için haftalık hatırlatma açar. 1 pazartesi, 7 pazardır. Saat Türkiye'de 09.00. `/remind_team off` kapatır. |
| `/privacy`, `/forget` | Veri açıklaması ve onayla silme |

Konular `mfa`, `fatura`, `dosya`, `qr`, `izin`, `ses`. Bağlamlar `genel`, `finans`, `ik`, `destek`. Yönetici serbest metin, kişi, URL veya alıcı listesi ekleyemez. Örneğin `/build qr destek` vardiya değişimi sırasında panodaki karekod vakasını öne alır.

## Mimari

```mermaid
flowchart TD
  A[Telegram özel sohbet] --> B[Workers webhook ve ortak motor]
  A --> C[tgcloud mesaj ve callback]
  M[Ortak Mini App] -->|imzalı initData| B
  M -->|Serverless.call| C
  B --> L[lesson.js · doğrulama ve puanlama]
  C --> L
  B --> D[(D1)]
  C --> E[(schema.js ve cache)]
  F[Günlük zamanlayıcı] --> G[Yetkiyi ve haftanın gününü kontrol et]
  G --> H[Gönderim gününü ayır]
  H --> I[Yalnız yapılandırılan sohbet]
```

- **Workers** ortak motorun webhook imza kontrolünü, mesaj başına hız sınırını ve güncelleme tekilleştirmesini korur. D1 toplama ve gün içindeki ilk kararı işaretleme aynı transaction içinde yapılır. `/tg/api/workshop` yalnızca geçerli, imzalı Telegram Mini App oturumunu kabul eder. Botun menüsü ve statik uygulama aynı Worker'dadır.
- **Telegram Serverless** için aynı ders modülü, iki handler, `workshop` endpoint'i, tablolar ve zamanlanmış görevler bulunur. SDK imzayı platformda doğrular. Kimlik yalnızca `ctx.initData.user` alanından alınır. Uygulama, bot adına veya alan adına bakarak güvenmez.
- Her iki uygulama aynı kart metinlerini ve yanıt kurallarını kullanır. Doğru seçeneği sunucu belirler. Kart listesinden cevap anahtarı ve gerekçe dönmez. Her turdaki ekran özeti ile ekipte günün ilk kararını sayan rapor farklı ölçümlerdir. Oran, güvenli karar sayısının toplam kararlara bölümüdür. Tek bot tek eğitim grubunu temsil eder.

## Rules of Engagement · Kapsam ve tehdit modeli

Yalnızca onaylı laboratuvar grubunda ve kurgusal içerikle çalışılır. Dış hedef listesi boştur. Ağ taraması, dış hedefe istek, sömürü, gerçek e-posta, parola isteme, çalışan listesi, yönlendirilebilir bağlantı ve dosya yükleme yoktur. Hedefe dokunan bir özellik, gerçek bulgu veya toplanmış kanıt bulunmaz. Katılımcıların kararları isim bazında raporlanmaz.

- **Sahte istekler** için Worker gizli webhook başlığını kontrol eder. Mini App'te Telegram imzası ve süresi denetlenir. Kullanıcı kimliği veya hazır puan gönderen gövdeler reddedilir. `/tg/auth/*` kapalıdır. `/start signup` kayıt başlatmaz.
- **Yetki ve kapsam** için yönetici kimliği Workers'ta `ADMIN_CHAT_IDS`, tgcloud'da sadece kurulum görevinin belirlediği kimlikler üzerinden kontrol edilir. Boş liste erişimi kapatır. Konu seçimi ve rapor yalnız özel sohbettedir. Hatırlatma alıcısı komutun yazıldığı sohbetten gelir. Görev çalışırken yetki tekrar kontrol edilir. Varsayılan olarak hatırlatma yoktur.
- **Tekrar ve kota** için komut, callback ve Mini App çağrıları kullanıcı başına dakikada 20 ile sınırlıdır. D1 ve tgcloud `cache.incr` kullanılır. İstek başına KV yazılmaz. Geçersiz girdi yansıtılmaz. Gönderimden önce benzersiz gün kaydı alınır, başarısız gönderim tekrar denenmez.

## Veriler ve saklama

| Kayıt | Amaç ve ömür |
|---|---|
| D1 `ka_totals` / tgcloud `results` | Gün, konu ve anonim sonuç. 30 gün. Gerçek ad, adres, ham cevap, parola ve tam yanıt saati bulunmaz. |
| D1 `ka_claims` / tgcloud `decision` cache | Aynı kimlik ve konu için ilk yanıtı sayar. Kararın doğruluğu burada bulunmaz. D1 eski günleri günlük temizler, cache en fazla 24 saat tutulur. |
| `ka_settings` / `settings` | Seçilen ilk kart ve tek hatırlatma hedefi, yönetici kimliği ve gün. En çok 90 gün. |
| `ka_dispatch` / `deliveries` | Tekrarlanan zamanlama çalışmasını önlemek için bugün ve dünün gün numarası. |
| Ortak motor | Telegram yönlendirme kimliği, son kullanım zamanı, oturum, kısa süreli sayaçlar ve güncelleme numarası. Ad, soyad ve kullanıcı adı girişte çıkarılır. Engellenmemiş pasif kullanıcılar 30 gün sonra temizlenir. tgcloud KV yalnızca yönetici listesi ve varsa Mini App adresi içindir. |

`/forget` özel sohbette onaylandığında yöneticinin ayarları, kişiye bağlı tekrar kayıtları ve hız sayaçları silinir. tgcloud onayı yalnız isteği yapan kişinin son isteminde beş dakika geçerlidir. Kişisel kayıtlar silindikten sonra kimliksiz toplamlar korunur. Kurulum yetkileri bot sahibinin kontrolündedir. Telegram'ın kendi sohbet geçmişi bot veritabanından bağımsızdır. Ortak motor çalışma günlüklerinde teknik kimlikler bulunabildiğinden kanıt videosunda yalnızca gerekli bölümler gösterilir.

tgcloud yazma işlemi tamamlanana kadar önbellek geçici olarak rastgele bir sonuç satırı numarası tutar. Yanıt kaybolursa tekrar denemesi aynı satırı kullanır. İşlem başarıyla sonuçlandığında bu numaranın yerine yalnızca tekrar işareti yazılır. Workers tarafında puan ve tekrar kaydı tek D1 işleminde eklenir. Arada silme onayı gelip isteğin hız sayacını kaldırırsa iki yazma da atlanır.

## Kurulum ve test

Depo kökünde Node 22.15 veya üzeriyle çalıştırılır. Proje Node 26 ile test edildi.

```sh
npm install --no-package-lock
npm run check
node scripts/check-workspaces.mjs
node --test bots/karar-atolyesi/workers/tests/workshop.test.mjs bots/karar-atolyesi/tgcloud/tests/bot.test.mjs
npx wrangler deploy --dry-run --config bots/karar-atolyesi/workers/wrangler.jsonc
```

Workers testleri gerçek SQLite üzerinde migration'ları uygular, test anahtarıyla initData imzalar ve sahte Telegram API'sine gider. tgcloud testleri ders deposunun SDK test ortamını kullanır. İki test paketi için de gerçek token gerekmiyor.

### Workers

1. Ayrı bir bot ve D1 oluştur. Git'in yok saydığı `workers/.dev.vars.config.jsonc` kopyasında D1 kimliğini ve `PUBLIC_URL` değerini ayarla. Üretim botunun kullanıcı adını kontrol et. `ADMIN_CHAT_IDS` yönetici kimliklerini içerir.
2. `workers/` içinde `npx wrangler d1 migrations apply DB --remote -c .dev.vars.config.jsonc` ile şemayı uygula. `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET` ve `ADMIN_TOKEN` değerlerini Cloudflare Secret olarak tanımla. `npx wrangler deploy -c .dev.vars.config.jsonc` ile dağıt.
3. `POST /admin/tg/setup` için yönetim anahtarını Bearer başlığında kullan. `GET /admin/tg/webhook` yanıtında `inSync` kontrolü yap. Anahtarları terminal çıktısına yazma.
4. Panel üzerinden tek dosyalı kurulumda `node dashboard.mjs` aynı kaynakları ve herkese açık üç statik dosyayı `.wrangler/dashboard.mjs` içine derler. Bu sürüm yalnız proje alan adını kabul eder. D1 bağlaması `DB`, dört değeri içeren şifreli JSON Secret `KA_CONFIG` olarak tanımlanır. Dördüncü değer `ADMIN_CHAT_IDS` alanıdır. Tetikleyiciler `15 3 * * *` ve `0 6 * * *` şeklindedir.

### Telegram Serverless ve bekleme listesi

Dersin [yerel çalıştırma rehberi](../../knowledge/06-tgcloud.md#bekleme-listesindeyken-yerel-telegram-testi) uygulanır. `tgcloud/.dev.vars.local` yalnız yerel deneme botunun token'ını, sayısal `TEST_USER_ID` değerini ve `LOCAL_ADMIN=0` seçimini içerir. Workers botu bu işlemde kullanılmaz.

```sh
npm run dev:tgcloud -- karar-atolyesi
```

Özel sohbette `/scenarios` → **Beklenmedik onay** → **Reddet ve güvenliğe bildir** ile başarılı yanıt alınır. `/readiness` yönetici olmayan kullanıcıya **Admins only.** döndürür. Yerel çalıştırıcı yalnız izin verilen hesabı işler ve açık olduğu sürece zamanlamaları çalıştırır. Mini App bu ortamda sunulmaz.

Erişim geldiğinde yerel süreci durdur. `tgcloud/` içinde `npx tgcloud login`, `npx tgcloud push`, `npx tgcloud migrate` ve `npx tgcloud run tasks/setup` ile kur. Kurulum girdisinde onaylı `adminIds` listesi ve gerçek `appUrl` bulunmalı. Ardından `npx tgcloud status` ve iki akışı gerçek platformda doğrula.

## Sınırlar

Hız sayaçları ve tgcloud tekrar kontrolü cache silinirse erken sıfırlanabilir. Ekip özeti yalnızca bir alıştırma göstergesidir. Küçük gruplarda oranlar kolay değişebilir. 30 günlük tgcloud sorgusu laboratuvar ölçeğindeki gruplar için tasarlandı. Kapalı yerel süreçte kaçırılan zamanlamalar telafi edilmez.

Workers ortak motoru webhook isteğini arka plandaki işlem bitmeden yanıtlar ve aynı güncelleme numarasını ikinci kez işlemez. Geçici bir kesintide kullanıcı aynı komutu yeniden gönderebilir. Hatırlatma görevleri alıcıyı ve ayarı gönderimden hemen önce yeniden kontrol eder.
