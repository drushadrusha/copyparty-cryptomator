# copyparty-cryptomator

a simple plugin for [copyparty](https://github.com/9001/copyparty) to open and create encrypted folders with [Cryptomator](https://cryptomator.org/).

click 🔐 to create a vault, or open an existing format 8 vault and enter its password. encryption happens in your browser.

[<img src="screenshots/create.png" width="49%" alt="New encrypted folder in copyparty">](screenshots/create.png)
[<img src="screenshots/unlock.png" width="49%" alt="Unlocking a Cryptomator vault">](screenshots/unlock.png)

## install

save [cryptomator.js](https://raw.githubusercontent.com/drushadrusha/copyparty-cryptomator/main/plugin/cryptomator.js) at the root of your site (`/cryptomator.js`). keep it read-only for users.

**config**

```ini
[global]
  js-browser: /cryptomator.js
```

**or CLI**

```sh
copyparty --js-browser=/cryptomator.js
```

restart copyparty and open it over HTTPS or localhost. use WebDAV and `rwmd` for full write access.

using a subdirectory? set `js-browser` to the actual URL path and add the response header `Service-Worker-Allowed: /` on that script only.

[WTFPL](LICENSE)
