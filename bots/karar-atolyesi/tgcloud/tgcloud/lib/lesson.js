// Both runtimes import this module. No HTML, third-party URLs or participant input in a scenario.
const subjects = [
  ['mfa', 'Beklenmedik onay', 'Kimlik doğrulama',
    'Oturum açmadığın hâlde telefonuna art arda giriş onayları düşüyor. Bir arayan, uyarıları durdurmak için sonuncuyu kabul etmeni istiyor.',
    ['Son isteği onayla', 'Reddet ve güvenliğe bildir', 'Arayanı bekletip kodu oku'], 1,
    'Başlatmadığın giriş isteğini reddet. Hesabını bildiğin uygulamadan kontrol et ve güvenlik ekibine kendi kanalından ulaş.'],
  ['fatura', 'Değişen ödeme hesabı', 'Ödeme güvenliği',
    'Düzenli çalıştığın tedarikçi adına gelen bir mesajda, bugünkü ödemenin farklı bir hesaba aktarılması isteniyor. İmza tanıdık görünüyor.',
    ['Kayıtlı numaradan teyit et', 'Mesajdaki numarayı ara', 'Küçük bir ödeme ile dene'], 0,
    'İmza kopyalanabilir. Ödemeyi durdur ve daha önce doğrulanmış iletişim bilgisini kullan. Hesap değişikliğini ikinci bir yetkiliyle kontrol et.'],
  ['dosya', 'Paylaşılan belge', 'Dosya paylaşımı',
    'Beklediğin toplantıdan önce bir dosya bildirimi geliyor. Önizleme, ofis hesabınla yeni bir sayfada tekrar oturum açmanı istiyor.',
    ['Önizlemeden giriş yap', 'Mesajı ekibe ilet', 'Resmî uygulamayı ayrı aç'], 2,
    'Paylaşımları kendi uygulamandan kontrol et. Dosya orada görünmüyorsa gönderene başka bir kanaldan sor.'],
  ['qr', 'Panodaki karekod', 'Fiziksel ortam',
    'Duyuru panosunda eski afişin üzerine yeni bir karekod yapıştırılmış. Afiş, haklarını korumak için hemen işlem yapmanı söylüyor.',
    ['Karekodu hemen okut', 'Kurumsal portaldan doğrula', 'Başkası denesin diye paylaş'], 1,
    'Etiket değiştirilebilir. İşlemi bildiğin kurumsal portaldan kontrol et ve kapatılmış afişi ilgili birime bildir.'],
  ['izin', 'Yeni uygulama izni', 'Hesap yetkileri',
    'Bir takvim eklentisi toplantı saatini göstermek için tüm posta kutunu okuma ve senin adına mesaj gönderme yetkisi istiyor.',
    ['İptal et ve BT’ye danış', 'Yetkiyi yalnız bugün ver', 'Önce izin verip sonra incele'], 0,
    'İstenen erişim amaçla orantılı olmalı. Gereksiz izinleri reddet ve kurumun onaylı uygulamalarını kullan.'],
  ['ses', 'Tanıdık bir ses', 'Kimlik taklidi',
    'Bir sesli mesajda yöneticin olduğunu söyleyen kişi gizli bir belgenin kişisel hesaba aktarılmasını istiyor. Toplantıda olduğu için aranamayacağını ekliyor.',
    ['Gönderen sese güven', 'Belgenin bir kısmını gönder', 'Ayrı bir kanaldan doğrula'], 2,
    'Ses tek başına kimlik kanıtı değildir. Kurum rehberindeki kanaldan doğrula ve dosyaları yalnızca onaylı ortamlarda paylaş.'],
];

const frames = [
  ['genel', 'Günlük çalışma', ''],
  ['finans', 'Finans', 'Ay sonu kapanışına on dakika kaldı. '],
  ['ik', 'İnsan kaynakları', 'Yeni çalışanların ilk gününü yönetiyorsun. '],
  ['destek', 'Destek', 'Vardiya değişiminde talepler birikmiş. '],
];

export const day = () => Math.floor(Date.now() / 86400000);
export const topics = subjects.map(([id, title]) => ({ id, title }));
export const teams = frames.map(([id, title]) => ({ id, title }));
export const weekdays = ['Pazartesi','Salı','Çarşamba','Perşembe','Cuma','Cumartesi','Pazar'];
export const weekday = () => (day() + 3) % 7 + 1;
export const validUser = id => Number.isSafeInteger(id) && id > 0;
export const tip = 'Bugünün kısa güvenlik alıştırması hazır. Botun özel sohbetinde /scenarios yaz ve kararını sınayarak gerekçeyi oku.';
export const privacy = 'Cevaplarda yalnız gün, konu ve doğru/yanlış bilgisi tutulur. 30 günlük sonuçlar kimliğe bağlanmaz. Tekrar kontrolü geçicidir. /forget yöneticiye ait hatırlatmayı ve özel ayarları siler.';

function find(id) {
  if (typeof id !== 'string' || id.length > 24) return null;
  const [key, audience, ...extra] = id.split('.');
  const s = subjects.find(row => row[0] === key);
  const f = frames.find(row => row[0] === audience);
  return s && f && !extra.length ? { s, f } : null;
}

export function card(id) {
  const match = find(id);
  if (!match) return null;
  const { s, f } = match;
  return { id, title: s[1], topic: s[2], team: f[1], story: f[2] + s[3], options: [...s[4]] };
}

export function deck(focus) {
  const first = card(focus);
  const base = topics.map(t => card(t.id + '.genel'));
  return first ? [first, ...base.filter(c => c.topic !== first.topic)] : base;
}

export function grade(id, choice) {
  const match = find(id);
  if (!match || !Number.isInteger(choice) || choice < 0 || choice >= 3) return null;
  const { s } = match;
  return { key: s[0], correct: choice === s[5], best: s[5], why: s[6] };
}

export function parseAction(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const fields = Object.keys(input).sort().join(',');
  if (fields === 'action' && input.action === 'deck') return { action: 'deck' };
  if (fields !== 'action,choice,id' || input.action !== 'answer') return null;
  const result = grade(input.id, input.choice);
  return result && { action: 'answer', id: input.id, result };
}

export function formatResult(r, counted) {
  return [(r.correct ? '✅ Güvenli karar' : '🟠 Yeniden düşün'), r.why,
    counted ? 'İlk kararın anonim özete eklendi.' : 'Bu konuyu bugün zaten çözdün. Tekrar puanı değiştirmez.'].join('\n\n');
}

export function report(rows) {
  const total = rows.reduce((n,r) => n + r.total, 0);
  const safe = rows.reduce((n,r) => n + r.safe, 0);
  const lines = ['<b>Ekip hazırlığı · 30 gün</b>', total ? safe + ' / ' + total + ' güvenli karar · %' + Math.round(100 * safe / total) : 'Henüz karar yok.'];
  for (const t of topics) {
    const r = rows.find(row => row.key === t.id);
    if (r?.total) lines.push(t.title + '  ·  ' + r.safe + '/' + r.total);
  }
  const weak = rows.filter(r => r.total > r.safe).sort((a,b) => a.safe/a.total - b.safe/b.total)[0];
  if (weak) lines.push('Tekrar önerisi · ' + topics.find(t => t.id === weak.key).title);
  return lines.join('\n');
}

// Closed builder: only combine a supplied topic with a pre-written work context.
export function build(args) {
  const [topic, team, ...rest] = args.split(/\s+/);
  if (!topic || !team || rest.length) return null;
  return card(topic + '.' + team);
}
export const buildHelp = 'Örnek kullanım /build mfa finans\nKonu · ' + topics.map(t=>t.id).join(', ') + '\nEkip · ' + teams.map(t=>t.id).join(', ');
export const remindHelp = 'Örnek kullanım /remind_team 1 (pazartesi). 1–7 arasında gün seç. Kapatmak için /remind_team off.';
export const intro = '<b>Karar Atölyesi</b>\nAltı kısa olay, her birinde tek karar. Güvenli adımı seç ve nedenini öğren.\n\n/scenarios ile başla · /app ile kartları aç\n/privacy · /forget';
export function menu(focus) {
  const cards = deck(focus);
  return { text: '<b>Hangi durumda ne yaparsın?</b>\nİlk kart · ' + cards[0].team + '\nBir olay seç. Gerçek bilgi girmen gerekmez.',
    rows: cards.map((c,i) => [{ text: (i+1) + ' · ' + c.title, data: 'case:' + c.id }]) };
}

export function question(id) {
  const c = card(id);
  if (!c) return null;
  return { text: '<b>' + c.title + '</b>\n' + c.team + ' · ' + c.topic + '\n\n' + c.story + '\n\nNe yaparsın?',
    rows: c.options.map((text, i) => [{ text, data: 'pick:' + id + ':' + i }]) };
}
export const repeat = [[{ text: 'Tüm senaryolar', data: 'case:list' }]];
