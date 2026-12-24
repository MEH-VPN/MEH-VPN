# مه — Meh VPN

**یک دکمه، بهترین سرور.**

مه یه اپلیکیشن VPN تک‌دکمه‌ایه: دکمه‌ی وسط صفحه رو می‌زنی، خودش سرورها رو
دریافت می‌کنه، تست می‌گیره و به بهترینش وصل می‌شه. نه لیست سرور داره، نه
تنظیمات، نه انتخاب کشور. برای کسایی ساخته شده که فقط می‌خوان وصل بشن.

نسخه‌ی ۲ مه از صفر با فلاتر بازنویسی شده و جای نسخه‌ی قبلی رو می‌گیره.
شناسه‌ی اپ همونه (`com.meh.vpn`) تا روی نسخه‌ی قبلی آپدیت بشه.

## چطور کار می‌کنه؟

۱. **دریافت سرورها** — از چند منبع عمومی کانفیگ می‌گیره (اول منبع خودمون،
بعد منبع‌های پشتیبان؛ برای هر منبع آینه‌ی جایگزین هم هست تا اگه گیت‌هاب
فیلتر بود باز هم برسه):

- [rzashakeri/v2ray-configs](https://github.com/rzashakeri/v2ray-configs)
- [itsyebekhe/PSG](https://github.com/itsyebekhe/PSG)
- [mhcfpTopic/config](https://github.com/mhcfpTopic/config)

۲. **غربال سریع (قیف)** — به محض باز شدن اپ، سرورها پشت صحنه دریافت و
کش می‌شن تا موقع زدن دکمه منتظر دانلود نمونی. سرورهای تکراری بر اساس
آدرس سرور حذف می‌شن و حداکثر ۱۰۰۰ سرور متنوع با یه اتصال ساده‌ی شبکه
غربال می‌شن (۱۲۸ تا هم‌زمان)؛ پروتکل‌های UDP مثل Hysteria2 و TUIC از
این غربال رد نمی‌شن و حذف هم نمی‌شن.

۳. **تست واقعی** — حداکثر ۱۰۰ سرور برتر غربال (سرورهایی که قبلاً روی
همین اینترنت جواب دادن اول از همه) با یه درخواست HTTP واقعی از داخل تونل
تست می‌شن؛ ۳۲ تا هم‌زمان، نه پینگ ساده، چون خیلی از سرورها پینگ دارن
ولی عملاً کار نمی‌کنن. به محض پیدا شدن یه سرور خوب، بدون انتظار برای
بقیه‌ی تست‌ها وصل می‌شی. پروتکل‌های پشتیبانی‌شده: VLESS (با Reality)،
VMess، Trojan، Shadowsocks، Hysteria2، TUIC، WireGuard و بقیه‌ی
پروتکل‌های sing-box.

۴. **اتصال و تست واقعی اینترنت** — سریع‌ترین سرورها (حداکثر ۸ تا) به
هسته‌ی [sing-box](https://sing-box.sagernet.org) داده می‌شن، با DNS امن
از داخل خود تونل (DoH روی 1.1.1.1 و DoT روی 8.8.8.8 به‌عنوان پشتیبان)،
فقط IPv4 (مسیرهای خراب IPv6 برنامه‌ها رو معطل می‌کنن) و QUIC بسته
(تا مرورگرها به جای هنگ کردن روی UDP/443 فوری روی TCP برگردن).
وصل شدن تونل به‌تنهایی موفقیت حساب نمی‌شه: روی هر سرور، از سریع‌ترین،
یه دانلود واقعی از داخل تونل تست می‌شه و فقط وقتی اینترنت واقعاً رد شد
«قطع کن» نشون داده می‌شه. سروری که وصل می‌شه ولی هیچی بالا نمیاره،
خودکار رد می‌شه و سرور بعدی امتحان می‌شه؛ اگه هیچ‌کدوم جواب ندن،
به جای اتصال الکی، «دوباره تلاش کن» می‌بینی.

۵. **اتصال فوری دفعه‌ی بعد** — بهترین سرورهای جلسه‌ی قبل ذخیره می‌شن تا
دفعه‌ی بعد اول با همونا فوری وصل بشی؛ اونا هم همون تست واقعی اینترنت رو
رد می‌کنن و فقط اگه جواب ندادن جست‌وجوی کامل انجام می‌شه. تا ۲۰ سرور
خوبِ قبلی هم یادش می‌مونه و دفعه‌ی بعد اول تستشون می‌کنه.

> ⚠️ سرورها عمومی‌ان و صاحبشون معلوم نیست. برای کارهای بانکی و حساس از
> مه (و هر VPN رایگان دیگه‌ای) استفاده نکن.

## پلتفرم‌ها

| پلتفرم | وضعیت |
|---|---|
| اندروید | ✅ آماده (APK از بخش Releases) |
| iOS | کدش هست؛ برای نصب روی گوشی مردم حساب توسعه‌دهنده‌ی اپل و تأیید اپ‌استور لازمه |
| ویندوز / لینوکس / مک | رابط کاربری آماده‌ست؛ هسته‌ی VPN این پلتفرم‌ها هنوز توی پلاگین sing_box در حال توسعه‌ست |

## ساختن از سورس

پیش‌نیاز: Flutter 3.50.4 (یا جدیدتر) و JDK 21 برای اندروید.

```bash
flutter pub get
flutter analyze
flutter test
flutter build apk --debug --split-per-abi
```

خروجی در `build/app/outputs/flutter-apk/` قرار می‌گیره. به خاطر حجم هسته‌ی
sing-box (حدود ۶۰ مگابایت برای هر معماری) APKها جدا جدا برای هر معماری
ساخته می‌شن؛ برای بیشتر گوشی‌ها نسخه‌ی `arm64-v8a` درسته.

بیلد رسمی با GitHub Actions انجام می‌شه
(`.github/workflows/build-apk.yml`): روی تگ نسخه (مثل `v2.0.0`) یا دستی از
تب Actions. امضای APK همون کلید قبلی مه‌ست تا آپدیت روی نسخه‌ی قدیمی نصب
بشه.

برای iOS، قبل از بیلد باید اکستنشن Packet Tunnel ساخته بشه:

```bash
flutter build ios --config-only
dart run sing_box:setup_ios
```

(حساب پولی توسعه‌دهنده‌ی اپل و فعال بودن قابلیت Network Extension لازمه.)

## ساختار کد

- `lib/main.dart` — رابط کاربری تک‌دکمه‌ای فارسی و راست‌چین
- `lib/meh_controller.dart` — منطق اتصال: کش، جست‌وجو، تست، اتصال، فیل‌اور
- `lib/config_pipeline.dart` — منطق خالص و تست‌شده‌ی پارس، حذف تکراری
  بر اساس آدرس سرور، انتخاب متنوع، قیف تست و رتبه‌بندی سرورها
- `lib/tcp_screen.dart` — غربال سریع TCP مرحله‌ی اول قیف
- `test/` — تست‌های واحد

## مجوز

مه تحت مجوز [GPL-3.0](LICENSE) منتشر می‌شه؛ هسته‌ی sing-box و پلاگین
`sing_box` هم GPL-3.0 هستن، پس هر نسخه‌ی منتشرشده‌ای از این اپ باید سورس
کاملش رو هم منتشر کنه.

---

## English summary

Meh is a one-button VPN app written in Flutter. Tap the button and it
fetches public V2Ray/sing-box configs from several subscription sources
(with mirrors), de-duplicates them, latency-tests a diverse sample with
real HTTP requests through each proxy, and connects to the fastest group
via the sing-box core — which then keeps the fastest living server active
and fails over automatically. The last-good group is cached for instant
reconnects. Android is the shipping platform; iOS code is present but
needs a paid Apple Developer account and App Store review, and desktop
VPN support in the `sing_box` plugin is still in development. Licensed
under GPL-3.0.
