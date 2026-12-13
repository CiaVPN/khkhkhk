# نصب‌کننده اندرویدی BMT Cloudflare

اپلیکیشن بومی اندروید برای انتشار BMT Relay روی Cloudflare Workers. رابط برنامه فارسی، راست‌چین و با فونت Vazirmatn است.

> **محدودهٔ عملکرد:** این برنامه نصب‌کننده و ناشر یک Cloudflare Worker است. به‌تنهایی یک VPN یا تونل شبکهٔ سیستم‌عامل اندروید ایجاد نمی‌کند. برای عملکرد رله باید فایل معتبر `relay_worker.js` متعلق به پروژهٔ BMT را انتخاب کنید؛ این مخزن در ابتدا آن فایل را نداشت و برنامه آن را از کاربر دریافت می‌کند.

## ساخت APK با GitHub Actions

هر بار که روی شاخهٔ `main` تغییر ثبت شود، Workflow اندروید اجرا می‌شود. اجرای دستی نیز از زبانهٔ **Actions → Android APK build → Run workflow** در GitHub ممکن است.

خروجی‌های Release در Artifact با نام `BMT-Cloudflare-Android-APKs` قرار می‌گیرند:

- `BMT-Cloudflare-arm64-release.apk` برای برچسب ABIِ `arm64-v8a`
- `BMT-Cloudflare-armeabi-release.apk` برای برچسب ABIِ `armeabi-v7a`

این برنامه از Java و APIهای اندروید استفاده می‌کند و کتابخانهٔ بومی (فایل `.so`) ندارد؛ بنابراین دو APK جداگانه برای درخواست کاربر ساخته می‌شوند، اما کد DEX در هر دو از نظر معماری پردازنده یکسان و روی هر دو ABI قابل اجرا است.

## مجوزهای API Token

در صفحهٔ ساخت توکن Cloudflare این دسترسی‌ها لازم‌اند:

- **Account → Workers Scripts → Edit**
- **User → Memberships → Read**

توکن فقط برای درخواست‌های مستقیم HTTPS به `https://api.cloudflare.com/client/v4` استفاده می‌شود. درخواست‌ها هدر `Authorization: Bearer <token>` دارند. توکن به Worker یا endpoint عمومی فرستاده نمی‌شود.

## اجزای احراز هویت و جریان درخواست

1. **ورود اعتبارنامه:** کاربر API Token را در فیلد مخفی وارد می‌کند. مقدار در متغیر حافظه نگهداری می‌شود و در `SharedPreferences`، گزارش‌ها یا فایل تنظیمات نوشته نمی‌شود.
2. **کشف حساب:** `CloudflareApi.listAccounts()` با درخواست `GET /memberships?status=accepted&per_page=50&page=N` عضویت‌های پذیرفته‌شده را صفحه‌بندی می‌کند و شناسهٔ ۳۲ کاراکتری حساب را استخراج می‌کند.
3. **بررسی دسترسی:** `GET /accounts/{account_id}/workers/subdomain` و `GET /accounts/{account_id}/workers/workers/{name}` دسترسی به حساب و Worker را بررسی می‌کنند.
4. **انتشار:** برنامه فایل Worker را اعتبارسنجی می‌کند، آن را Base64 می‌کند و با `POST .../versions` نسخهٔ جدید می‌سازد. اگر ENROLL_KEY فعال باشد، در همان درخواست فقط به‌عنوان Binding نوع `secret_text` با نام `ENROLL_KEY` ارسال می‌شود.
5. **نصب اولیه:** در نصب اولیه ابتدا مسیر عمومی غیرفعال می‌شود، Migration با `new_sqlite_classes: ["Room"]` منتشر می‌شود، سپس نسخهٔ اصلی با Binding مربوط به Durable Object منتشر می‌شود.
6. **فعال‌سازی و سلامت:** Deployment روی ۱۰۰٪ ترافیک تنظیم می‌شود، مسیر `workers.dev` فعال می‌شود و سپس `GET https://{worker}.{subdomain}.workers.dev/health` بدون ارسال API Token آزمایش می‌شود.

### مدیریت توکن و کلید ثبت‌نام

- **Cloudflare API Token:** فقط در حافظهٔ فرایند است؛ با بستن برنامه از بین می‌رود. هرگز در تنظیمات محلی یا Log نوشته نمی‌شود.
- **ENROLL_KEY:** به‌صورت اختیاری تولید یا وارد می‌شود و هنگام انتشار به Cloudflare به‌عنوان Secret Binding می‌رود. این مقدار نیز در تنظیمات یا Log ذخیره نمی‌شود.
- **تنظیمات پایدار:** فقط Account ID، نام Worker، زیر دامنه، URI انتخاب فایل و حالت نصب ذخیره می‌شوند.
- **حالت بدون کلید:** اگر ENROLL_KEY غیرفعال باشد، برنامه Secret را به نسخهٔ جدید اضافه نمی‌کند. در این حالت هر کسی که آدرس رله را بداند می‌تواند برای ثبت ARM تلاش کند؛ فقط وقتی از این حالت استفاده کنید که سیاست دسترسی پروژهٔ BMT آن را می‌پذیرد.
- **خطاها:** کد HTTP و پیام خطای Cloudflare نمایش داده می‌شوند؛ مقدار Token و Secret در Log چاپ نمی‌شوند.

## استفاده

1. در برنامه API Token را وارد کنید.
2. «شناسایی خودکار حساب‌ها» را بزنید یا Account ID را وارد کنید.
3. فایل `relay_worker.js` یا ZIP بسته‌ای که آن فایل را درون خود دارد انتخاب کنید.
4. در صورت نیاز ENROLL_KEY را فعال و کلید را وارد/تولید کنید.
5. برای Worker تازه «تشخیص خودکار» یا «نصب اولیه» و برای Worker موجود «به‌روزرسانی» را انتخاب کنید.
6. اتصال را بررسی و سپس انتشار را تأیید کنید.

برنامه Worker موجود را حذف نمی‌کند. حالت به‌روزرسانی Migration قبلی را دوباره اجرا نمی‌کند.

## ساخت محلی

با JDK 17، Android SDK 35 و Gradle 8.9:

    gradle clean assembleArm64Release assembleArmeabiRelease

فونت Vazirmatn در برنامه به‌صورت محلی بسته‌بندی شده است و مجوز SIL Open Font License 1.1 آن در `app/src/main/assets/fonts/OFL.txt` آمده است.

## نکتهٔ آزمون نهایی

ساخت APK در GitHub Actions قابل بررسی است؛ اما انتشار واقعی Worker تا وقتی کاربر در خود برنامه Token معتبر، Account ID و فایل `relay_worker.js` سازگار را وارد/انتخاب نکند قابل آزمایش نیست. هیچ Token یا کلید محرمانه‌ای نباید در GitHub یا این مخزن commit شود.
