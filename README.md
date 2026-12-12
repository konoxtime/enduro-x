# ENDuro X на Cloudflare Pages

Структура: `public/` — сайт, `functions/api/[[path]].js` — бэкенд (админка, заявки, защита от ботов).

## Деплой через GitHub (рекомендуется)
1. Создайте репозиторий на GitHub и загрузите в него содержимое этой папки (`public`, `functions`).
2. Cloudflare → Workers & Pages → Create → Pages → Connect to Git → выберите репозиторий.
3. Build command — пусто. Build output directory — `public`. Нажмите Deploy.
4. Cloudflare → Storage & Databases → KV → Create namespace (например, `enduro-kv`).
5. Проект Pages → Settings → Bindings → Add → KV namespace: имя переменной `DB`, выберите созданный namespace.
6. Settings → Variables and Secrets: добавьте `ADMIN_PASSWORD` (длинный пароль) и `SESSION_SECRET` (любая случайная строка), тип Secret.
7. Deployments → Retry deployment (чтобы привязки применились).

## Деплой через Wrangler (альтернатива)
    npm i -g wrangler && wrangler login
    wrangler pages deploy public --project-name enduro-x
Затем выполните шаги 4–7.

## Админка
Откройте `https://ВАШ-ПРОЕКТ.pages.dev/#admin`, введите ADMIN_PASSWORD.

## Защита
Включите в Cloudflare: Security → Bots → Bot Fight Mode и правило Rate Limiting для `/api/*`.
Свой домен: проект Pages → Custom domains.
