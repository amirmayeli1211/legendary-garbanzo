# RIX MTProxy Manager — Railway (FLAT)

همه فایلها در **یک پوشه مادر** و بدون سابفولدراند. هیچ پوشهای برای بازکردن وجود ندارد.

## Railway و هزینه
- حساب Railway **۵ دلار credit رایگان** دارد (طبق گفته کاربر)؛ بنابراین محدودیت ۱ دلار قبلی منسوخ است.
- تمام اجزا داخل **یک سرویس Railway** اجرا میشوند: پنل + API + SQLite + policy daemon + موتور MTProxy.
- موتور MTProxy توسط `install_mtproxy.sh` از منبع رسمی Telegram نصب میشود — دقیقاً همان الگوی پنلهای VPN.
- هیچ VPS، Cloudflare Worker، دیتابیس خارجی یا سرویس پولی جانبی وجود ندارد.
- startup سرویس نیاز به `gcc`, `make`, `libssl-dev`, `zlib1g-dev` دارد (همه از منابع رایگان سیستم).

## متغیرهای محیطی (فقط ۲ عدد)
- `ADMIN_PASSWORD`
- `SESSION_SECRET` (حداقل ۳۲ کاراکتر)

## اجرا
```bash
sh install_mtproxy.sh
python -m uvicorn main:app --host 0.0.0.0 --port $PORT
```

## تست
```bash
DB_PATH=/tmp/rix.db ADMIN_PASSWORD=test SESSION_SECRET=$(python3 -c 'print("x"*48)') python -m pytest -q
```
نتیجه تأییدشده: **16 passed**.

## فایلها
- `main.py` — wiring؛ `auth.py`, `users.py`, `proxies.py`, `sponsored.py`, `sponsors.py`, `stats.py` — API
- `repository.py`, `migrations.py`, SQL migrations — DB
- `policy.py`, `daemon.py`, `traffic.py`, `secret.py`, `engine.py`, `store.py` — موتور و policy
- `tasks.py` — workerها و heartbeat
- `ui_*.html/css/js` — پنل RTL فارسی
- `test_*.py` — تستها

بدون deploy یا اجرای دائمی توسط تیم.
