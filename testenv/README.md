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
