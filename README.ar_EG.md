![3X-UI Classic](media/classic/header.png)

<p align="center">
<a href="README.md">English</a> · <a href="README.fa_IR.md">فارسی</a> · <a href="README.ar_EG.md">العربية</a> · <a href="README.zh_CN.md">中文</a> · <a href="README.es_ES.md">Español</a> · <a href="README.ru_RU.md">Русский</a>
</p>

# 3X-UI Classic

لوحة لإدارة Xray على خادم لينكس واحد بواجهة 3X-UI الكلاسيكية.

أدر المستخدمين والاشتراكات والتوجيه وخدمات Aether وPaqet وTor المحلية. يمكنك معاينة إعدادات Nginx وتفعيل HTTP/3 لكل نطاق وجدولة نسخ احتياطية مشفرة.

[![مدير الخدمات المحلية](media/classic/en-cores.png)](docs/GALLERY.md)

## البناء من المصدر

هذه نسخة تجريبية مستقلة مبنية على 2.9.4. استخدم Git وDocker على جهاز يطابق معمارية الخادم. اختبر الحزمة محليًا واحتفظ بنسخة احتياطية قبل الترقية. لا تستخدم مثبّت الإصدار 3 من المشروع الأصلي.

```sh
git clone https://github.com/ali2000hos/3x-ui-classic.git
cd 3x-ui-classic
./scripts/package.sh
```

[Docker](OPERATIONS.md#docker) · [Linux](OPERATIONS.md#linux) · [Docs / EN + FA](docs/README.md) · [Screenshots](docs/GALLERY.md) · [Security](SECURITY.md) · [Credits](docs/CREDITS.md) · [GPL-3.0](LICENSE)
