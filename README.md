# SecureDrop (Vue 3 + Node.js)
Требуется Node.js 20+.

    npm install
    npm run build     # собрать Vue-клиент в dist/
    npm start         # http://localhost:3000
    npm test          # тесты сервера и криптографии (без зависимостей)

Разработка клиента: `npm run dev` (Vite, прокси /api на :3000, сервер запустить отдельно).
Для публичного доступа поставьте за HTTPS (Web Crypto работает только в secure context; localhost разрешён).

## Архитектура
- Клиент (Vue): AES-256-GCM, RSA-OAEP 3072, SHA-256 через Web Crypto API (src/crypto.js).
- Сервер (server.cjs, без зависимостей): хранит `<id>.bin` (шифртекст) и `<id>.json` (IV, обёрнутый ключ, срок). Сам проверяет срок, удаляет просроченное (раз в минуту и при обращении), ограничивает размер (50 МБ), валидирует ID, rate limit, CSP.
- Срок действия входит в AAD GCM: подмена срока на сервере ломает расшифровку.
