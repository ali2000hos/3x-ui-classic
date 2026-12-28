# راهنمای نصب و کار با 3X-UI Classic

[Docker](#docker) · [Linux](#linux) · [Panel map](#panel-map) · [Backup](#backup) · [Upgrade](#upgrade) · [Troubleshooting](#troubleshooting)

این راهنما برای مدیر سرور و ایجنتی است که یک پنل را روی یک میزبان پیاده می‌کند. برای تغییر سورس [AGENTS.md](AGENTS.md) را بخوانید. نصب تازه، ارتقای نسخهٔ موجود و آزمایش موقت سه کار جدا هستند. قبل از اقدام، مسیر داده، معماری، پورت‌ها و مالک سرویس را مشخص کنید.

```sh
git clone https://github.com/ali2000hos/3x-ui-classic.git
cd 3x-ui-classic
git rev-parse HEAD
docker version --format '{{.Server.Arch}}'
```

## Docker

**Local trial.** Run in Bash with Docker on your own computer. Build from this checkout, enter a unique password and use a new container. Only the panel is published on loopback. The trial is temporary.

```bash
docker build -t classic:local .
```

پس از ساخت موفق، در Bash یک نام و رمز یکتا برای تست تعیین کنید. از گذرواژهٔ واقعی سرور استفاده نکنید. مدیر Docker می‌تواند محیط کانتینر را ببیند.

```bash
(
  set -eu
  export XUI_INIT_USERNAME=classic-demo
  read -rsp 'New trial password: ' XUI_INIT_PASSWORD
  echo
  export XUI_INIT_PASSWORD
  test -n "$XUI_INIT_PASSWORD"
  docker run --rm -d --name classic-trial --cap-drop ALL \
    -p 127.0.0.1:21541:2053 \
    -e XUI_INIT_USERNAME -e XUI_INIT_PASSWORD \
    -e XUI_ENABLE_FAIL2BAN=false classic:local
)
```

Open [the local panel](http://127.0.0.1:21541/) with `classic-demo` and the password you entered. Check Overview and Xray Configs → Core Manager. Stop with `docker stop classic-trial`. The anonymous data volume is removed on exit. This example exposes no inbound or subscription ports.

دستور آزمایشی داده‌ها را پس از توقف نگه نمی‌دارد. برای نگهداری داده از volume مستقل روی `/etc/x-ui` استفاده کنید. نام و رمز اولیه فقط هنگام ایجاد کاربر در دیتابیس خالی اعمال می‌شوند. بدون این دو مقدار در اجرای مستقیم، حساب پیش‌فرض قابل پیش‌بینی است. کانتینر را با اطلاعات پیش‌فرض در دسترس عمومی قرار ندهید.

[Compose اصلی](docker-compose.yml) از شبکهٔ میزبان استفاده می‌کند. قبل از اجرا هر دو مقدار XUI_INIT را در تنظیمات محلی خارج از Git برای سرویس `3xui` تعیین کنید و آدرس‌های شنود و فایروال را بررسی کنید. اجرای عادی Docker سرویس‌های Nginx و Tor میزبان را کنترل نمی‌کند. فایل [Fail2ban اختیاری](docker-compose.fail2ban.yml) دسترسی شبکه را افزایش می‌دهد. برای این مسیر [راهنمای نصب](docs/INSTALL.md) را بخوانید.

## Linux

Build on a machine matching the target architecture. Transfer the archive, checksum and scripts from the same revision over a trusted channel. These example commands assume a fresh amd64 host and the repository root. Change `amd64` to `arm64` where appropriate.

```bash
./scripts/package.sh
(cd dist && sha256sum -c x-ui-linux-amd64.tar.gz.sha256)
sudo bash ./install.sh --no-ssl ./dist/x-ui-linux-amd64.tar.gz
```

در نصب تازهٔ بدون TLS، پورت، مسیر و حساب تولیدشده را در محل امن ثبت کنید. برای دسترسی از رایانهٔ مدیر، عدد 12345 را با پورت چاپ‌شده و نام میزبان را با سرور خود جایگزین کنید.

```sh
ssh -N -L 127.0.0.1:21541:127.0.0.1:12345 user@server.example.org
```

در مرورگر از `http://127.0.0.1:21541/` همراه مسیر خصوصی چاپ‌شده استفاده کنید. نشست فعلی SSH را تا تأیید ورود دوم باز نگه دارید. برای نصب روی سرور دارای پنل، ابتدا بخش ارتقا را بخوانید.

## Panel map

| بخش | وظیفه و روش بررسی |
|---|---|
| نمای کلی / Overview | مصرف منابع، اتصال‌ها، وضعیت و نسخهٔ Xray و گزارش‌ها. بعد از تغییر وضعیت پردازش را بررسی کنید. |
| ورودی‌ها / Inbounds | ساخت شنونده، انتخاب پروتکل و انتقال، افزودن کاربر، سقف مصرف و زمان انقضا. برای آزمون یک کاربر موقت و پورت آزاد انتخاب کنید. |
| اشتراک / Subscriptions | انتشار لینک، JSON و Clash، مدیریت مسیر و قالب اشتراک. با حساب آزمایشی خروجی و اعتبار زمان را بررسی کنید. لینک‌ها محرمانه‌اند. |
| خروجی‌ها / Outbounds | تعیین مقصد ترافیک با برچسب یکتا. پیش از حذف، قواعد وابسته را بررسی کنید. |
| مسیریابی / Routing Rules | تطبیق دامنه، IP یا ورودی با خروجی. ترتیب قواعد را با یک مقصد مجاز امتحان کنید. |
| DNS و Geo | تنظیم حل نام و داده‌های دامنه و IP. دسترسی به منبع و اعتبار فایل را قبل از جایگزینی بررسی کنید. |
| Reverse و Balancers | اتصال bridge و portal و انتخاب میان خروجی‌ها. تنظیم سمت مقابل مستقل است. [آزمایش تونل](testenv/README.md) |
| تنظیمات پنل | حساب، مسیر ورود، شنود، TLS، اشتراک، اعلان‌های تلگرام و دسترسی‌های API. تغییر مسیر و پورت ممکن است نشست را قطع کند. |
| هسته‌ها / Core Manager | Xray از داشبورد کنترل می‌شود. [Aether](docs/AETHER.md) برای WARP و Psiphon، [Paqet](docs/PAQET.md) برای تونل آزمایشی و Tor برای خروجی محلی است. نمونه بسازید، شروع کنید و آماده‌شدن SOCKS را جدا از دسترسی شبکه بررسی کنید. |
| دامنه و بکاپ | ایجاد سایت، انتخاب مسیر محلی، TLS، IP واقعی، کشور، HTTP/3، فیلتر User-Agent و بکاپ. [راهنمای کامل](docs/LOCAL_SERVICES.md) |
| API و MCP | از توکن read برای خواندن مجاز و full فقط برای مدیریت استفاده کنید. MCP پیش‌فرض خاموش است و پس از فعال‌سازی با POST زیر مسیر پایه در `panel/api/mcp` کار می‌کند. فهرست API با سطح دسترسی یکسان نیست. |

### نمونهٔ کار از ابتدا تا پایان

۱. در نمای کلی وضعیت Xray را بررسی کنید. در ورودی‌ها یک کاربر کوتاه‌مدت بسازید و اتصال، مصرف و اشتراک او را روی محیط تست تأیید کنید.

۲. برای خروجی محلی، نمونهٔ کلاینت را طبق [راهنمای هسته‌ها](docs/CORE_MANAGER.md) اجرا کنید. «افزودن خروجی» پیش‌نویس Xray می‌سازد. برای همان ورودی قاعده بسازید و تنظیمات Xray را جداگانه ذخیره و اعمال کنید. برای بازگشت ابتدا قاعده و سپس خروجی را بردارید.

۳. در «دامنه و بکاپ» ابتدا پیش‌نمایش بگیرید. برای تغییر Nginx به لینوکس، سرویس نصب‌شده، مجوز لازم و `XUI_MANAGE_NGINX=true` نیاز دارید. کنترل پورت‌های اصلی و فایروال همچنان بر عهدهٔ مدیر است. پس از اعمال، ورود، اشتراک و اتصال واقعی را جداگانه بررسی کنید.

## Backup

از «بکاپ‌ها» کلید عمومی age را وارد کنید، انتخاب داده‌های هسته و تعداد نسخه‌ها را بررسی کنید، یک نسخه بسازید و دانلود کنید. رمزگشایی را خارج از سرور امتحان کنید. نسخهٔ بدون رمز ممکن است شامل تمام اسرار مدیر و کاربران باشد. برنامهٔ روزانه با UTC اجرا می‌شود.

| محل پیش‌فرض | کاربرد |
|---|---|
| `/usr/local/x-ui` | نصب بومی برنامه و فایل‌های اجرایی |
| `/etc/x-ui/x-ui.db` | دیتابیس SQLite |
| `/etc/x-ui/cores` | تنظیمات، نسخه‌ها و داده‌های هسته‌های محلی |
| `/etc/x-ui/local` | تنظیمات سایت و برنامهٔ بکاپ و آرشیوهای دانلودی |
| `/etc/letsencrypt` و فایل‌های اختصاصی Nginx | جدا از بکاپ پنل نگهداری شوند |

با تغییر `XUI_DB_FOLDER` سه مسیر مربوط به داده جابه‌جا می‌شوند. برای بازیابی ابتدا [محتوای آرشیو](docs/LOCAL_SERVICES.md) را در مسیر خصوصی بررسی کنید. سرویس را متوقف کنید، دادهٔ فعلی را جداگانه حفظ کنید، مالکیت و مجوزها را کنترل و بعد از راه‌اندازی نسخهٔ سازگار، ورود و سرویس‌ها را دوباره بیازمایید.

## Upgrade

Back up the database, core data, keys, certificates and host configuration independently. Keep the previous package. Verify the new archive as above, then use the matching update script on the installed Linux host.

```bash
sudo bash ./update.sh ./dist/x-ui-linux-amd64.tar.gz
```

بعد از ارتقا ورود، مسیر پایه، کاربران، مصرف، اشتراک، خروجی‌ها و گواهی را بررسی کنید. اگر نسخهٔ جدید نتوانست اجرا شود، وضعیت بازیابی خودکار و گزارش سرویس را بخوانید. قبل از بازگرداندن دستی، سازگاری دیتابیس و باینری را بررسی کنید. بسته و دیتابیس متناظر را با هم نگه دارید.

## Troubleshooting

| نشانه | بررسی اول |
|---|---|
| خطای ۴۰۴ پنل | پورت، مسیر پایه، دامنه و تونل SSH |
| خطای ۴۰۳ مسیر | کشور مجاز، شبکهٔ Cloudflare، فیلتر User-Agent و سطح توکن |
| نبود امکان اعمال Nginx | حالت پیش‌نمایش، متغیر محیط، سطح دسترسی، گواهی و `nginx -t` |
| هسته روشن است ولی اتصال ندارید | آمادگی SOCKS، خروجی ذخیره‌شده، ترتیب قواعد و نتیجهٔ تست مقصد |
| مشکل اجرای سرویس | روی systemd از `systemctl status x-ui`، روی OpenRC از `rc-service x-ui status` و برای آزمایش Docker از `docker logs classic-trial` استفاده کنید. گزارش را قبل از اشتراک‌گذاری پاک‌سازی کنید. |
