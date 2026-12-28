![3X-UI Classic](media/classic/header.png)

<p align="center">
<a href="README.md">English</a> · <a href="README.fa_IR.md">فارسی</a> · <a href="README.ar_EG.md">العربية</a> · <a href="README.zh_CN.md">中文</a> · <a href="README.es_ES.md">Español</a> · <a href="README.ru_RU.md">Русский</a>
</p>

# 3X-UI Classic

使用经典的 3X-UI 界面，在一台 Linux 服务器上管理 Xray。

管理用户、订阅、路由以及本地的 Aether、Paqet 和 Tor 进程。应用前可预览 Nginx 配置，按域名启用 HTTP/3，并定时创建加密备份。

[![本地核心管理](media/classic/en-cores.png)](docs/GALLERY.md)

## 从源码构建

这是基于 2.9.4 的独立预览版。请在与目标服务器架构相同的机器上使用 Git 和 Docker 构建。升级前请在隔离环境中测试并做好备份。上游项目的 3.x 安装程序不适用于本分支。

```sh
git clone https://github.com/ali2000hos/3x-ui-classic.git
cd 3x-ui-classic
./scripts/package.sh
```

[Docker](OPERATIONS.md#docker) · [Linux](OPERATIONS.md#linux) · [Docs / EN + FA](docs/README.md) · [Screenshots](docs/GALLERY.md) · [Security](SECURITY.md) · [Credits](docs/CREDITS.md) · [GPL-3.0](LICENSE)
