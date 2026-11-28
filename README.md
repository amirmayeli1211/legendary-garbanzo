# RIX MTProxy Manager — Railway (FLAT)

همه فایلها در **یک پوشه مادر** و بدون سابفولدراند. هیچ پوشهای برای بازکردن وجود ندارد.

## Railway و هزینه
- حساب Railway **۵ دلار credit رایگان** دارد (طبق گفته کاربر)؛ بنابراین محدودیت ۱ دلار قبلی منسوخ است.
- تمام اجزا داخل **یک سرویس Railway** اجرا میشوند: پنل + API + SQLite + policy daemon + موتور MTProxy.
- مسیر واقعی ترافیک: `Railway TCP proxy (tokaido.proxy.rlwy.net:34015) -> policy daemon (8443) -> mtproto-proxy (8444) -> Telegram`. دیمون policy سهمیه، انقضاء، مسدودی و شمارش بایت را واقعی اعمال میکند؛ پنل هیچ عدد ساختگی نشان نمیدهد.
- هنگام بوت، اگر دیتابیس خالی باشد، یک پراکسی با آدرس واقعی TCP proxy و یک کاربر با همان `MTPROXY_SECRETS` ساخته میشود؛ تغییرات پنل طی ۱۰ ثانیه توسط worker به موتور اعمال میشود.
- موتور MTProxy توسط `install_mtproxy.sh` از منبع رسمی Telegram ساخته میشود — دقیقاً همان الگوی پنلهای VPN.
- هیچ VPS، Cloudflare Worker، دیتابیس خارجی یا سرویس پولی جانبی وجود ندارد.
- وابستگیهای کامپایل (`gcc`, `make`, `libssl-dev`, `zlib1g-dev`) توسط `nixpacks.toml` با `aptPkgs` موقع **build** نصب و موتور همانجا ساخته میشود؛ بنابراین خطای `openssl/evp.h: No such file or directory` هنگام استارت رخ نمیدهد.
- Railway در این حساب builder=docker را در BUILD_IMAGE رد میکند، پس `railway.toml` صریحاً `builder = "nixpacks"` را مشخص میکند. استارت سرویس فقط وجود فایلها را چک میکند.

## متغیرهای محیطی
- `ADMIN_PASSWORD`
- `SESSION_SECRET` (حداقل ۳۲ کاراکتر)
- اختیاری: `MTPROXY_BIN` (پیشفرض `/opt/mtproxy/bin/mtproto-proxy`) و `MTPROXY_DATA_DIR` (پیشفرض `/app/data/mtproxy`) — بوتاسترپ و `engine.py` هر دو از همان متغیرها استفاده میکنند.
- اختیاری: `MTPROXY_SECRETS` — لیست secretهای ۳۲ کاراکتر hex با جداکننده کاما یا نقطهویرگول. وقتی باینری، فایلهای runtime و حداقل یک secret معتبر موجود باشند، `EngineSupervisor` هنگام startup موتور را راهاندازی میکند؛ در غیر اینصورت دیپلای موفق میشود و `/health` مقدار `engine=unavailable` برمیگرداند.

## نسخه جدید — Xray VLESS + WebSocket روی دامنه اصلی
- مسیر دوم (`xray`): `https://rix-mtproxy-production.up.railway.app:443` → لبه TLS ریلوی → **Caddy** روی `$PORT` → `/ws-...` به **Xray VLESS+WS** (127.0.0.1:10000)، بقیه مسیرها به پنل (127.0.0.1:8081).
- دلیل: شبکههایی که الگوی `*.proxy.rlwy.net` را فیلتر میکنند میتوانند از دامنه اصلی استفاده کنند. کلاینت باید Xray/V2Ray (مثل v2rayNG) باشد؛ تلگرام از VLESS پشتیبانی نمیکند و مسیر MTProto قدیمی همجنان فعال است.
- متغیرها: `XRAY_UUID` (شناسه مشتری)، `XRAY_WS_PATH`، `PANEL_PORT=8081`. باینرهای پینشده Xray v26.11.9 و Caddy v2.11.4 توسط `install_xray.sh` موقع build نصب میشوند.
- لینک و QR ساختهشده پنل نشانی `vless://...@domain:443?security=tls&type=ws&path=...` است و تنها با احراز هویت مدیر قابل خواندن است.

## اجرا
```bash
sh install_mtproxy.sh
python -m uvicorn main:app --host 0.0.0.0 --port $PORT
```

## تست
```bash
DB_PATH=/tmp/rix.db ADMIN_PASSWORD=test SESSION_SECRET=$(python3 -c 'print("x"*48)') python -m pytest -q
```
نتیجه تأییدشده: **25 passed** (شامل ۹ تست رگرسیون مسیر بوتاسترپ، builder، هماهنگی پورت، wiring سوپروایزر و عدم افشای secret در لاگ).

## فایلها
- `main.py` — wiring؛ `auth.py`, `users.py`, `proxies.py`, `sponsored.py`, `sponsors.py`, `stats.py` — API
- `repository.py`, `migrations.py`, SQL migrations — DB
- `policy.py`, `daemon.py`, `traffic.py`, `secret.py`, `engine.py`, `store.py` — موتور و policy
- `tasks.py` — workerها و heartbeat
- `ui_*.html/css/js` — پنل RTL فارسی
- `test_*.py` — تستها
- `nixpacks.toml` / `Dockerfile` / `.dockerignore` — بیلد اصلی نیکسپکس و ساخت موتور MTProxy؛ Dockerfile تصویر جایگزین است

## هماهنگی پورت و کاربر موتور
- پرچم `-H` موتور و `DaemonConfig.upstream_port` هر دو `8444`-اند؛ دیمون روی `8443` گوش میدهد و به `8444` فوروارد میکند، بنابراین فاصله قدیمی `443` ↔ `8444` حذف شد.
- موتور با `-u nobody` از طریق `setuid()` امتیاز را کاهش میدهد؛ اسکریپت بوتاسترپ اجازهای پوشه و فایلها را طوری تنظیم میکند (`755` / `644`) که کاربر `nobody` بتواند `proxy-secret` و `proxy-multi.conf` را بخواند.

بدون deploy یا اجرای دائمی توسط تیم.
