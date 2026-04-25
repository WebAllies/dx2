# DX Task Hub

Local web dashboard for managing user logins and saved DX9001 accounts.

## Run

```bash
python3 webapp.py
```

Open `http://127.0.0.1:8000`.

Useful environment variables:

- `DX_BASE_URL`: defaults to `https://dx9001.com`
- `DX_WEB_HOST`: defaults to `127.0.0.1`
- `DX_WEB_PORT`: defaults to `8000`
- `DX_WEB_DB`: defaults to `dx_web.sqlite3`
- `DX_WEB_SECRET_FILE`: defaults to `.dx_web_secret`
- `DX_MAX_CONCURRENCY`: defaults to `50`

Keep `.dx_web_secret` backed up. It encrypts stored DX account passwords; replacing it will make existing saved DX passwords unreadable.
