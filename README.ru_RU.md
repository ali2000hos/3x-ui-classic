![3X-UI Classic](media/classic/header.png)

<p align="center">
<a href="README.md">English</a> · <a href="README.fa_IR.md">فارسی</a> · <a href="README.ar_EG.md">العربية</a> · <a href="README.zh_CN.md">中文</a> · <a href="README.es_ES.md">Español</a> · <a href="README.ru_RU.md">Русский</a>
</p>

# 3X-UI Classic

Панель управления Xray на одном сервере Linux с классическим интерфейсом 3X-UI.

Управляйте пользователями, подписками, маршрутизацией и локальными процессами Aether, Paqet и Tor. Проверяйте настройки Nginx перед применением, включайте HTTP/3 для отдельных доменов и создавайте зашифрованные резервные копии по расписанию.

[![Управление локальными процессами](media/classic/en-cores.png)](docs/GALLERY.md)

## Сборка из исходного кода

Это предварительная версия на основе 2.9.4. Для сборки нужны Git и Docker на машине с архитектурой целевого сервера. Проверьте пакет в изолированной среде и сделайте резервную копию перед обновлением. Установщик 3.x относится к исходному проекту.

```sh
git clone https://github.com/ali2000hos/3x-ui-classic.git
cd 3x-ui-classic
./scripts/package.sh
```

[Docker](OPERATIONS.md#docker) · [Linux](OPERATIONS.md#linux) · [Docs / EN + FA](docs/README.md) · [Screenshots](docs/GALLERY.md) · [Security](SECURITY.md) · [Credits](docs/CREDITS.md) · [GPL-3.0](LICENSE)
