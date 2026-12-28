# Security reports · گزارش امنیتی

Report issues affecting **3X-UI Classic** to the maintainers of this fork. Include the affected commit, installation method, impact and a minimal demonstration using synthetic data. There is no published long-term support schedule for this preview.

Use **Security → Report a vulnerability** in this repository when available. If that option is missing, open an issue titled **Private reporting contact requested** containing only a request for a private contact. Wait for a private channel before sharing any details.

Never post live panel URLs, passwords, cookies, API tokens, private keys, subscription links, databases or unredacted logs. Revoke exposed credentials before submitting a report.

## فارسی

اگر گزینهٔ گزارش خصوصی در بخش Security فعال است، گزارش را همان‌جا ثبت کنید. در غیر این صورت فقط درخواست راه ارتباطی خصوصی را در Issues بفرستید. تا دریافت مسیر خصوصی، جزئیات آسیب‌پذیری را منتشر نکنید.

شناسهٔ کامیت، روش نصب، اثر مشکل و نمونهٔ ساختگی را آماده کنید. آدرس پنل، لینک اشتراک، نشست، توکن، کلید و دیتابیس را در گزارش عمومی قرار ندهید. دسترسی‌های افشاشده را لغو کنید.

## Release verification · بررسی بسته

Classic release tags use the `c-X.Y.Z` prefix, optionally followed by a prerelease suffix such as `-rc.1`. Verify the [repository owner and release](https://github.com/ali2000hos/3x-ui-classic/releases) before downloading. If no suitable release exists, follow the [source build instructions](OPERATIONS.md#linux). A matching SHA-256 file detects differences from that checksum, but does not independently authenticate the publisher.

نام تگ نسخه‌های Classic با `c-` شروع می‌شود. برای دریافت بسته و فایل بررسی صحت، ابتدا مالک مخزن و نام انتشار را بررسی کنید. اگر فایل بررسی صحت موجود نیست یا با بسته تطابق ندارد، نصب را متوقف کنید. برای گزارش مشکل فقط نام فایل، شناسهٔ کامیت یا تگ و اطلاعات عمومی لازم را بفرستید.
