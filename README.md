> [!IMPORTANT]
> Проект находится в стадии активной разработки и доработки. Возможны баги.

> [!CAUTION]
> Использовать на свой страх и риск. 

# ***Быстрый старт***
### *Ссылки для скачивания и запуска настройки. Занимает примерно 3-5 минут*
<details>
  <summary>Windows</summary>
  
  ```bash
  mkdir equa; cd equa; curl.exe -fsSLO https://github.com/heoolabs/equa/releases/latest/download/installer-windows-amd64.exe; .\installer-windows-amd64.exe
  ```
</details>

<details>
  <summary>Linux amd64</summary>
  
  ```bash
  mkdir -p equa && cd equa && curl -fsSLO https://github.com/heoolabs/equa/releases/latest/download/installer-linux-amd64 && chmod +x ./installer-linux-amd64 && ./installer-linux-amd64
  ```

</details>

<details>
  <summary>Android/Linux arm64</summary>
  
  ```bash
  pkg install -y curl proot && mkdir -p equa && cd equa && curl -fsSLO https://github.com/heoolabs/equa/releases/latest/download/installer-android-arm64 && chmod +x ./installer-android-arm64 && termux-chroot ./installer-android-arm64
  ```

</details>

## Конфигурация
### Конфигурация используется везде одна:
```json
{
 "server": "--IP:PORT OF YOUR SERVER--",
 "localhost": "127.0.0.1:1080",
 "servername": "--SITE-DONOR DOMAIN--",
 "label": "12 bytes of crypto/rand",
 "sharedkey": "32 bytes of crypto/rand",
 "fingerprint": "chrome",
 "furje": {
  "w1": 0.35,
  "w2": 0.3,
  "freq1_min": 0.3,
  "freq1_max": 1.24,
  "freq2_min": 1.25,
  "freq2_max": 2.3,
  "min_len": 111,
  "len_range": 333
 }
}
```

* [protocol.md](./protocol.md) - архитектура протокола
* [security.md](./security.md) - известные недочеты, баги, уязвимости, сигнатуры

### Рабочие файлы
* [nequas.go](./nequas.go) - сервер, тянет код из /internal/servemux, /internal/certgen/
* [nequac.go](./nequac.go) - клиент
* [parsejson.go](./parsejson.go) - настройка конфига. Импорт, экспорт, создание с нуля
* [installer.go](./installer.go) - установщик. Скачивает последние релизы сервера, клиента, конфигуратора, а так же [RealiTLScanner](https://github.com/XTLS/RealiTLScanner/), а затем запускает настройку.
* [certgen.go](./internal/certgen/certgen.go) - генератор сертификатов. Проверяет так же при старте сервера, не устарел ли сертификат по его серийному номеру(записывается в `server.crt.donor`)
* [session.go](./internal/servemux/session.go) - мультиплексирование для сервера

## Благодарности и сторонние инструменты (Credits)
* [RealiTLScanner](https://github.com/XTLS/RealiTLScanner/) (проект XTLS) - используется в установщике для поиска подходящих доменов (SNI). Спасибо авторам за хороший и удобный инструмент!
