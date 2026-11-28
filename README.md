# RIX MTProxy Manager — Railway (FLAT)

همه فایلها در **یک پوشه مادر** و بدون سابفولدراند. هیچ پوشهای برای بازکردن وجود ندارد.

## Railway و هزینه
- حساب Railway **۵ دلار credit رایگان** دارد (طبق گفته کاربر)؛ بنابراین محدودیت ۱ دلار قبلی منسوخ است.
- تمام اجزا داخل **یک سرویس Railway** اجرا میشوند: پنل + API + SQLite + policy daemon + موتور MTProxy.
- موتور MTProxy توسط `install_mtproxy.sh` از منبع رسمی Telegram ساخته میشود — دقیقاً همان الگوی پنلهای VPN.
- هیچ VPS، Cloudflare Worker، دیتابیس خارجی یا سرویس پولی جانبی وجود ندارد.
- وابستگیهای کامپایل (`gcc`, `make`, `libssl-dev`, `zlib1g-dev`) در `Dockerfile` نصب و موتور موقع **build** ساخته میشود؛ بنابراین خطای `openssl/evp.h: No such file or directory` هنگام استارت دیگر رخ نمیدهد.
- Railway با دیدن `Dockerfile` از builder داکر استفاده میکند (`railway.toml` هم `builder = "docker"` را مشخص میکند). استارت سرویس فقط وجود فایلها را چک میکند.
- `nixpacks.toml` یک fallback است: اگر builder به nixpacks برگردد، با `aptPkgs` هدرهای openssl را نصب میکند (صرف `nixPkgs` کافی نیست).

## متغیرهای محیطی
- `ADMIN_PASSWORD`
- `SESSION_SECRET` (حداقل ۳۲ کاراکتر)
- اختیاری: `MTPROXY_BIN` (پیشفرض `/opt/mtproxy/bin/mtproto-proxy`) و `MTPROXY_DATA_DIR` (پیشفرض `/app/data/mtproxy`) — بوتاسترپ و `engine.py` هر دو از همان متغیرها استفاده میکنند.
- اختیاری: `MTPROXY_SECRETS` — لیست secretهای ۳۲ کاراکتر hex با جداکننده کاما یا نقطهویرگول. وقتی باینری، فایلهای runtime و حداقل یک secret معتبر موجود باشند، `EngineSupervisor` هنگام startup موتور را راهاندازی میکند؛ در غیر اینصورت دیپلای موفق میشود و `/health` مقدار `engine=unavailable` برمیگرداند.

## اجرا
```bash
sh install_mtproxy.sh
python -m uvicorn main:app --host 0.0.0.0 --port $PORT
```

## تست
```bash
DB_PATH=/tmp/rix.db ADMIN_PASSWORD=test SESSION_SECRET=$(python3 -c 'print("x"*48)') python -m pytest -q
```
نتیجه تأییدشده: **24 passed** (شامل ۸ تست رگرسیون مسیر بوتاسترپ، هماهنگی پورت، wiring سوپروایزر و عدم افشای secret در لاگ).

## فایلها
- `main.py` — wiring؛ `auth.py`, `users.py`, `proxies.py`, `sponsored.py`, `sponsors.py`, `stats.py` — API
- `repository.py`, `migrations.py`, SQL migrations — DB
- `policy.py`, `daemon.py`, `traffic.py`, `secret.py`, `engine.py`, `store.py` — موتور و policy
- `tasks.py` — workerها و heartbeat
- `ui_*.html/css/js` — پنل RTL فارسی
- `test_*.py` — تستها
- `Dockerfile` / `.dockerignore` / `nixpacks.toml` — بیلد داکر، fallback نیکسپکس و ساخت موتور MTProxy

## هماهنگی پورت و کاربر موتور
- پرچم `-H` موتور و `DaemonConfig.upstream_port` هر دو `8444`-اند؛ دیمون روی `8443` گوش میدهد و به `8444` فوروارد میکند، بنابراین فاصله قدیمی `443` ↔ `8444` حذف شد.
- موتور با `-u nobody` از طریق `setuid()` امتیاز را کاهش میدهد؛ اسکریپت بوتاسترپ اجازهای پوشه و فایلها را طوری تنظیم میکند (`755` / `644`) که کاربر `nobody` بتواند `proxy-secret` و `proxy-multi.conf` را بخواند.

بدون deploy یا اجرای دائمی توسط تیم.
