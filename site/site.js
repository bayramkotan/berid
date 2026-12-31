"use strict";
// No tracking, no cookies, nothing from other sites. The chosen language is kept in the
// browser only.
const WORDS = {
  tr: {
    title: "berid: yalnız ikinizin okuyabildiği mesajlar",
    i_title: "Yazışmaya davetlisin", i_text: "berid’i aç, “Yeni sohbet”i seç ve bu adresi yapıştır. Orada gördüğün çini bununla aynı olmalı.", i_copy: "Adresi kopyala", i_get: "berid’i indir", i_note: "Adres, bağlantının # işaretinden sonraki bölümündedir. Tarayıcın o bölümü bu siteye göndermez.", copied: "Kopyalandı",
    h_title: "Yalnız ikinizin okuyabildiği mesajlar", h_text: "Telefon numarası, e-posta, hesap yok. Adresin, anahtarının parmak izidir ve berid ondan bir çini çizer.", h_get: "İndir", h_for: "{0} için indir", h_all: "Bütün sistemler",
    w_title: "Mesaj nereden geçer", w1: "Senin cihazın", w1t: "MLS ile, yani RFC 9420 standardıyla şifreler. Anahtarlar, kişiler ve mesajlar yalnız parolanın açtığı tek bir dosyada durur.", w2: "Aktarıcı", w2t: "Şifreli mesajı alınana kadar, en çok 30 gün saklar. Anahtarı yoktur ve gönderme isteklerinde ad yazmaz. Mesajın kime, ne zaman, hangi boyutta ve hangi IP adresinden geldiğini görebilir.", w3: "Onun cihazı", w3t: "Şifreyi çözer. İkiniz de aynı otuz rakamı görürsünüz. Karşılaştırırsanız arada kimse olmadığını bilirsiniz.",
    p_title: "Söz değil, kanıt", p1: "berid her dakika çalışan programın parmak izini alır ve GitHub’ın açık kaynak koddan derlerken imzaladığıyla karşılaştırır. İmza, yazarı dahil kimsenin değiştiremediği herkese açık bir kayıtta durur.", p2: "Bağlantının gerçekten ulaştığı adresi ve orada bulduğu sertifikayı gösterir. Bir şirket vekili ya da antivirüs bağlantıyı açmaya çalışırsa berid reddeder ve bunu söyler.", p3: "berid hakkında berid’e inanman gerekmez. İndirdiğin dosyayı GitHub’ın kendi aracıyla kontrol et:",
    n_title: "Yapamadıkları", n1: "Hiçbir sunucu ne çalıştırdığını uzaktan kanıtlayamaz. berid, aktarıcının kendisi hakkında söylediğini gösterir ve bunun onun sözü olduğunu belirtir.", n2: "Kanıt, programın kaynak kodla aynı olduğunu gösterir; kodda hata olmadığını değil. Henüz bağımsız bir denetim yapılmadı.", n3: "Bir kimlik tek cihazda çalışır. Başka cihaza geçmek için yedek var.", n4: "Parolayı kimse sıfırlayamaz. Kaybolursa kimlik de kaybolur.",
    d_title: "İndir", d_version: "Sürüm", d_text: "Özgür ve açık kaynak. Her dosyanın kanıtı yayın sayfasında yanında durur.", d_setup: "Kurulum", d_single: "Tek dosya", d_any: "Bütün dağıtımlar için", d_smart: "Dosyada ücretli yayıncı sertifikası olmadığı için Windows uyarabilir. Yukarıdaki kanıt sana öyle bir sertifikadan fazlasını söyler.", d_terminal: "Terminal için", d_release: "Bütün dosyalar ve kanıtları",
    r_title: "Kendi aktarıcın", r_text: "Aktarıcı, sıradan web hosting için tek bir PHP dosyası ya da sunucu için Go ile yazılmış küçük bir programdır. İnsanlar aynı aktarıcıyı kullandıklarında birbirine ulaşır.", r_how: "Nasıl kurulur",
    f_text: "Berîd, erken dönem İslam devletlerinin posta teşkilatıydı: atlılar, menziller ve mührü bozulmadan ulaşan mektuplar.",
  },
  ar: {
    title: "بريد: رسائل لا يقرؤها سواكما",
    i_title: "أنت مدعو للمراسلة", i_text: "افتح berid واختر «محادثة جديدة» والصق هذا العنوان. يجب أن تكون الزخرفة هناك مثل هذه.", i_copy: "نسخ العنوان", i_get: "الحصول على berid", i_note: "العنوان هو ما يلي علامة # في الرابط، ولا يرسل متصفحك هذا الجزء إلى الموقع.", copied: "تم النسخ",
    h_title: "رسائل لا يقرؤها سواكما", h_text: "بلا رقم هاتف ولا بريد ولا حساب. عنوانك هو بصمة مفتاحك، ومنها يرسم berid زخرفة.", h_get: "تنزيل", h_for: "تنزيل لنظام {0}", h_all: "كل الأنظمة",
    w_title: "أين تمر الرسالة", w1: "جهازك", w1t: "يشفّر بمعيار MLS ‏(RFC 9420). المفاتيح وجهات الاتصال والرسائل في ملف واحد لا تفتحه إلا عبارة مرورك.", w2: "المُرحِّل", w2t: "يحفظ الرسالة المشفرة حتى تُستلم، 30 يومًا على الأكثر. لا يملك مفاتيح، ولا تحمل طلبات الإرسال اسمًا. يمكنه أن يرى لمن الرسالة ومتى وحجمها وعنوان IP الذي جاءت منه.", w3: "جهاز الطرف الآخر", w3t: "يفك التشفير. يرى كلاكما الأرقام الثلاثين نفسها، وإن قارنتماها علمتما ألا أحد في الوسط.",
    p_title: "دليل لا وعود", p1: "كل دقيقة يأخذ berid بصمة البرنامج الذي يعمل ويقارنها بما وقّعه GitHub حين بناه من المصدر العلني. التوقيع في سجل عام لا يستطيع أحد تغييره، حتى المؤلف.", p2: "يعرض العنوان الذي يصل إليه اتصالك فعلًا والشهادة التي يجدها هناك. وإن حاول وسيط شركة أو مضاد فيروسات فتح الاتصال رفض berid وأخبرك.", p3: "لا يلزمك أن تصدّق berid عن نفسه. تحقق من الملف الذي نزّلته بأداة GitHub:",
    n_title: "ما لا يستطيعه", n1: "لا يستطيع أي خادم أن يثبت عن بُعد ما يشغّله. يعرض berid ما يقوله المُرحِّل عن نفسه ويبيّن أنه قوله فقط.", n2: "يُظهر الدليل أن البرنامج يطابق المصدر، لا أن المصدر خالٍ من الأخطاء. لم يُجرَ تدقيق مستقل بعد.", n3: "تعمل الهوية على جهاز واحد، وتوجد نسخة احتياطية للانتقال إلى غيره.", n4: "لا أحد يستطيع إعادة تعيين عبارة المرور. إن ضاعت ضاعت الهوية.",
    d_title: "التنزيل", d_version: "الإصدار", d_text: "حر ومفتوح المصدر. دليل كل ملف بجانبه في صفحة الإصدارات.", d_setup: "برنامج التثبيت", d_single: "ملف واحد", d_any: "لكل التوزيعات", d_smart: "قد يحذّر Windows لأن الملف بلا شهادة ناشر مدفوعة. الدليل أعلاه يخبرك بأكثر مما تخبرك به شهادة كهذه.", d_terminal: "للطرفية", d_release: "كل الملفات وأدلتها",
    r_title: "مُرحِّلك الخاص", r_text: "المُرحِّل ملف PHP واحد لاستضافة عادية، أو برنامج صغير بلغة Go لخادم. يصل الناس بعضهم إلى بعض حين يستخدمون المُرحِّل نفسه.", r_how: "كيفية الإعداد",
    f_text: "كان البريد ديوان المراسلات في الدول الإسلامية الأولى: فرسان ومحطات ورسائل تصل مختومة.",
  },
};
const root = document.documentElement;
const EN = { title: document.title, copied: "Copied", h_for: "Download for {0}" };
for (const e of document.querySelectorAll("[data-t]")) EN[e.dataset.t] = e.textContent;
const version = root.dataset.version;
const file = (name) => `https://github.com/bayramkotan/berid/releases/download/v${version}/${name.replace("{v}", version)}`;
for (const a of document.querySelectorAll("[data-f]")) a.href = file(a.dataset.f);

let words = EN;
const agent = navigator.userAgent;
const system = /Windows/.test(agent) ? ["Windows", "berid-desktop-v{v}-windows-amd64-setup.exe"]
  : /Linux/.test(agent) && !/Android/.test(agent) ? ["Linux", `berid-desktop-v{v}-linux-${/aarch64|arm64/.test(agent) ? "arm64" : "amd64"}.tar.gz`] : null;

function speak(l) {
  words = { ...EN, ...WORDS[l] };
  root.lang = l;
  root.dir = l === "ar" ? "rtl" : "ltr";
  document.title = words.title;
  for (const e of document.querySelectorAll("[data-t]")) e.textContent = words[e.dataset.t];
  for (const b of document.querySelectorAll("[data-l]")) b.setAttribute("aria-pressed", String(b.dataset.l === l));
  document.querySelector(".mark").textContent = l === "ar" ? "بريد" : "berid";
  document.querySelector("#shot").src = `app-${l}.webp`;
  if (system) {
    const main = document.querySelector("#main-download");
    main.textContent = words.h_for.replace("{0}", system[0]);
    main.href = file(system[1]);
  }
}
const remember = (l) => { try { if (l) localStorage.setItem("language", l); return localStorage.getItem("language"); } catch { return null; } };
for (const b of document.querySelectorAll("[data-l]")) b.addEventListener("click", () => { remember(b.dataset.l); speak(b.dataset.l); });
const wish = remember() ?? (navigator.languages ?? [navigator.language]).map((l) => l.slice(0, 2)).find((l) => l === "en" || l in WORDS);
speak(wish === "en" || wish in WORDS ? wish : "en");

// Any 32 letters make a tile; these are not addresses of anybody.
const letters = "abcdefghijklmnopqrstuvwxyz234567";
let x = 88172645;
const next = () => ((x ^= x << 13), (x ^= x >>> 17), (x ^= x << 5), (x >>> 0) % 32);
for (let i = 0; i < 25; i++) document.querySelector(".wall").append(tile(Array.from({ length: 32 }, () => letters[next()]).join(""), 120));

function look() {
  const address = location.hash.slice(1).toLowerCase();
  const invited = /^[a-z2-7]{32}$/.test(address);
  document.querySelector("#invite").hidden = !invited;
  document.querySelector(".hero").hidden = document.querySelector(".shot").hidden = invited;
  if (!invited) return;
  document.querySelector(".invite-tile").replaceChildren(tile(address, 190));
  document.querySelector(".address").textContent = address.match(/.{4}/g).join(" ");
  document.querySelector("#copy").onclick = async (e) => {
    const b = e.currentTarget;
    await navigator.clipboard.writeText(address);
    b.textContent = words.copied;
    setTimeout(() => (b.textContent = words.i_copy), 1800);
  };
}
addEventListener("hashchange", () => /^#[a-z2-7]{32}$/i.test(location.hash) && look());
look();
