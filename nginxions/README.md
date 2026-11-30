# nginxions

Обратный прокси на nginx со встроенной защитой: WAF на машинном обучении, CrowdSec, свой центр сертификации
и mTLS, аналитика трафика и роли. Всё настраивается в одном интерфейсе и работает без облака.

Код NginxionS — в `backend/nginxions/` и `frontend/src/nginxions/`; изменения файлов NPMplus помечены `NginxionS:`.
Образ `nginxions` собирается из `Dockerfile` этого каталога (CI); быстрый dev-образ — `deploy/dev/Dockerfile`.
Файлы NPMplus, которые NginxionS не использует, удалены (список — в `CLAUDE.md`, «Удалено из upstream»).

Запуск, документация и архитектура — в корне репозитория: `README.md`, `CODE_OF_CONDUCT.md`, `CLAUDE.md`.
