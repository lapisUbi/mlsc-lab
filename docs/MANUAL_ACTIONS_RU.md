# Ручные действия

Локальные test/formal/MEASURE не имеют блокеров. Остались только действия, для
которых в текущем этапе не было разрешения или отдельной машины.

## H-01 — Docker exact revision

* Блокер: Docker/Compose исключены из текущего разрешения; старый image не равен `50304cd…`.
* Машина: этот Fedora host.
* После разрешения: `systemctl --user start docker-desktop`, затем
  `DOCKER_CONTEXT=desktop-linux ./scripts/demo-compose` и
  `DOCKER_CONTEXT=desktop-linux ./scripts/check-compose`.
* Проверка: новые unique `containers-*` и `compose-*` status со source identity,
  verified mounts, E1/E2/E7 и успешными cleanup records.
* Возобновление: обновить status/WHAT только ссылками на новые evidence.

## H-02 — Clean setup с новой trust pair

* Блокер: новая venv, установка lock и генерация fresh test keys требуют отдельного согласования.
* Машина: отдельный временный checkout на этом host; оригинальный key не менять.
* Команды: создать `.venv`, установить только `requirements.lock`, выполнить bootstrap,
  tests и E1/E2/E7 с новой test keypair.
* Проверка: новый public trust, private key только во временном checkout, 0600,
  отсутствие private key в archive/manifest.
* Возобновление: добавить clean-copy evidence; не называть same-host второй машиной.

## H-03 — Cross-machine reproduction

* Блокер: второй хост не предоставлен.
* Проверка: распаковать handoff archive, проверить manifest и выполнить документированный
  source rebuild либо exact-release verification.
* Затронуто: только claim о переносимости; текущие локальные результаты остаются валидными.

Аудит и границы: [security-review.md](security-review.md),
[INDEPENDENT_REVIEW_RU.md](INDEPENDENT_REVIEW_RU.md). Старые результаты не удаляются.
