![3X-UI Classic](media/classic/header.png)

<p align="center">
<a href="README.md">English</a> · <a href="README.fa_IR.md">فارسی</a> · <a href="README.ar_EG.md">العربية</a> · <a href="README.zh_CN.md">中文</a> · <a href="README.es_ES.md">Español</a> · <a href="README.ru_RU.md">Русский</a>
</p>

# 3X-UI Classic

Panel para administrar Xray en un único servidor Linux con la interfaz clásica de 3X-UI.

Gestiona usuarios, suscripciones, rutas y procesos locales de Aether, Paqet y Tor. Revisa los cambios de Nginx, activa HTTP/3 por dominio y programa copias cifradas.

[![Gestor de procesos locales](media/classic/en-cores.png)](docs/GALLERY.md)

## Compilar desde el código fuente

Esta versión de prueba deriva de 2.9.4. Usa Git y Docker en un equipo con la arquitectura del servidor. Prueba el paquete en un entorno aislado y guarda una copia antes de actualizar. El instalador de la rama 3.x corresponde al proyecto original.

```sh
git clone https://github.com/ali2000hos/3x-ui-classic.git
cd 3x-ui-classic
./scripts/package.sh
```

[Docker](OPERATIONS.md#docker) · [Linux](OPERATIONS.md#linux) · [Docs / EN + FA](docs/README.md) · [Screenshots](docs/GALLERY.md) · [Security](SECURITY.md) · [Credits](docs/CREDITS.md) · [GPL-3.0](LICENSE)
