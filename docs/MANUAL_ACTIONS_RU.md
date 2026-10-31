# Ручные действия

Локальные test/formal/MEASURE для `d8e3c37a45dfd62618ce41dfddeb505665a5e2b0` завершены без блокеров.
Остались только проверки, исключённые из текущего разрешения или требующие другой машины.

## H-01 — Docker/Compose exact revision

* Блокер: Docker/Podman и запуск Docker Desktop не были разрешены для этой стадии;
  сохранённый image относится к другой source identity.
* Машина: этот Fedora host.
* После отдельного разрешения: запустить документированные `scripts/demo-compose`
  и `scripts/check-compose` на чистой exact revision.
* Проверка: новые unique status с image/source identity, mounts, E1/E2/E7 и cleanup.

## H-02 — Clean setup с новой test trust pair

* Блокер: новая venv, установка lock и генерация fresh test keys не были разрешены.
* Машина: отдельная временная копия; исходные trust/key не менять.
* Проверка: fresh public trust, private key только во временной копии, tests и E1/E2/E7.

## H-03 — Cross-machine reproduction

* Блокер: второй хост не предоставлен.
* Проверка: manifest/extraction и один документированный workflow на другой машине.

## H-04 — Полный dependency SCA/provenance review

* Блокер: выполнена только выборочная read-only сверка; сетевой SCA всех 59
  зависимостей и криптографическая проверка всех attestations не входили в стадию.
* Проверка: exact inventory, official advisories, происхождение каждого wheel и
  регрессии после обновления lock. См. [DEPENDENCIES_RU.md](DEPENDENCIES_RU.md).

Аудит и границы: [AUDIT_CLOSURE_RU.md](AUDIT_CLOSURE_RU.md),
[STAGING_CONTEXT_RU.md](STAGING_CONTEXT_RU.md). Старые evidence не удаляются.
