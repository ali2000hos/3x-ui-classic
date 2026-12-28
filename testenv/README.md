# محیط تست

سه پنل محلی: `a` (پورت 2101)، `b1` (2102)، `b2` (2103)، با ورود پیش‌فرض، و `target` که IP فرستنده را برمی‌گرداند.

```bash
docker compose -f testenv/docker-compose.yml up -d --build
```

## دیتابیس قدیمی (تست ارتقا)

`fixtures/x-ui-2.9.1-legacy-reverse.db` با `make-fixture.py` از یک پنل 2.9.1 ساخته شده: یک bridge، یک portal، خروجی VMess و یک inbound.
برای ساخت دوباره، تگ `v2.9.1` را build کن، روی `127.0.0.1:2054` اجرا کن و اسکریپت را با همان نشانی اجرا کن.

با این دیتابیس هسته بالا می‌آید ولی تونل قدیمی تا آخر فاز 3 خاموش است.

## تست تونل reverse

تصویر را بساز و اسکریپت را اجرا کن. اسکریپت کانتینرهای `a`، `b1` و `target` را از صفر می‌سازد.

```bash
docker compose -f testenv/docker-compose.yml build a
```

```bash
python3 testenv/tunnel_test.py
```

## تست تب Reverse

```bash
python3 testenv/tab_test.py prepare
```

بعد در مرورگر روی `a` یک portal بساز، لینک تونل را کپی کن، روی `b1` با آن bridge بساز، ذخیره و ری‌استارت کن:

```bash
python3 testenv/tab_test.py check
```

## تست نصب و بازگشت نسخه

`install_test.sh` سرویس، دیتابیس و تنظیمات پنل را پاک می‌کند. آن را فقط در کانتینر موقت بدون اتصال به مسیرهای واقعی پنل اجرا کنید. در کانتینر Alpine مجهز به OpenRC، از `docker run --init` استفاده کنید تا فرایندهای متوقف‌شده جمع‌آوری شوند. اگر PID 1 دستور `sleep` باشد، PID پنل قبلی می‌تواند بعد از توقف به حالت zombie بماند و OpenRC هنگام بازگشت نسخه به اشتباه سرویس را در حال اجرا تشخیص دهد.

بسته و فایل `.sha256` باید کنار هم باشند. داخل کانتینر آزمایشی، با مسیر متناسب با معماری، اجرا کنید.

```bash
bash testenv/install_test.sh /pkg/x-ui-linux-arm64.tar.gz
```

برای بررسی محتویات بسته بدون نصب در Linux، از ریشهٔ مخزن `sh testenv/package_test.sh` را اجرا کنید. این بررسی از فایل‌های نمونه استفاده می‌کند.
