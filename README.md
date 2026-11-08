# MLSC lab

Локальная исполняемая лаборатория безопасности цепочки поставки ML-модели.
Python 3.12 / Linux x86_64. Проверено на Fedora, zsh; точки входа написаны на Python.

Самый короткий воспроизводимый запуск нового учебного workflow:

```sh
cd /home/lapis/Documents/Universität/Diploma/mlsc-lab
./mlsc setup       # один раз: только hash-pinned зависимости в .venv
./mlsc workflow    # Auto MPG regression + два AIT security-log classifier + подпись + gate + MLflow
./mlsc ui          # реальный loopback-only security demo: http://127.0.0.1:8765
./mlsc regression-ui     # тот же gate для Auto MPG Ridge: http://127.0.0.1:8767
./mlsc regression-check  # C2-проверка и inference последнего подписанного Ridge release
./mlsc serve       # активная проверенная модель и запросы: http://127.0.0.1:8766
./mlsc mlflow      # локальный Tracking UI: http://127.0.0.1:5000
```

Для единого ручного hosted AIT + CI pipeline и отдельного локального демо:

```sh
./mlsc ait-ui       # http://127.0.0.1:8769; запуск только кнопкой
./mlsc ait-run      # отдельное локальное демо, без hosted CI
./mlsc ait-predict  # C2-проверка последнего ручного release и один запрос
./mlsc ait-history  # сохранённые поколения и реальные timeline, если они записаны
```

По умолчанию `ait-ui` управляет одним GitHub Actions run и показывает реальные
последовательные стадии: CI → Dataset → Training → Quality → Sign → C2 → Result.
Запуск требует подтверждения, чистого опубликованного SHA и авторизации `gh`.
UI не делает push, не повторяет неопределённый dispatch и не использует локальный fallback.

Отдельный локальный AIT workflow вручную готовит фиксированную выборку, с нуля обучает
`LogisticRegression` и `MLPClassifier`, показывает holdout-метрики, подписывает
MLP package, выполняет C2, один прогноз и E2/E7. Постоянного сервера, timer,
автоматического переобучения или доставки нет. Подробнее:
[docs/MANUAL_AIT_RU.md](docs/MANUAL_AIT_RU.md).

Длинные пути к ключам, policy, release и `.venv` для этих команд вводить не
нужно. Каждый `workflow` создаёт новые каталоги, отдельный учебный ключ и новый
MLflow run; старые результаты не перезаписываются. Подробное объяснение:
[docs/WORKFLOW_RU.md](docs/WORKFLOW_RU.md).

Минимальный GitHub Actions CI опубликован в приватном репозитории:
[docs/GITHUB_CI_RU.md](docs/GITHUB_CI_RU.md). Он запускает полный test suite и
реальный MLSC C2 gate с эфемерными CI-only ключами, принимая корректный
пакет и fail-closed отклоняя подмену. CI — это автоматический процесс, MLSC — вызываемая
им проверка. Repository secrets, локальные AIT данные/ключи и deployment не используются.

Основной режим AIT UI использует ручной GitHub Actions release-workflow
`.github/workflows/ait-release.yml`. Он сначала требует успеха тестов и
MLSC control gate, а только затем получает official AIT no-PCAP archive,
обучает `LogisticRegression` и `MLPClassifier`, применяет quality gate,
подписывает выбранный пакет временным учебным ключом, выполняет C2 и
публикует только допущенную копию как workflow artifact. Это не CT и не
deployment. Новая unified версия UI/workflow проверена локально. Первый hosted
запуск этой версии остаётся отдельным явным действием пользователя; обычный
push запускает только code CI, не AIT release pipeline.

Локальный эквивалент build и потребительской проверки:

```sh
./mlsc ci-build --archive data/external/ait-lds-v2.1/russellmitchell_no-pcaps.zip \
  --acquisition data/external/ait-lds-v2.1/acquisition.json \
  --expected-commit "$(git rev-parse HEAD)" --output /tmp/ait-approved-release
./mlsc ci-consume --bundle /tmp/ait-approved-release \
  --trusted-public-key /separate/trust/demo-public.pem \
  --trusted-policy /separate/trust/consumer-policy.json \
  --request /separate/request.json
```

`ci-build` требует чистую Git-ревизию. Пути `/separate/...` — не готовые
файлы, а напоминание: потребитель должен получить trusted public key и
policy по отдельному доверенному каналу. Ключ, скачанный вместе с
пакетом, сам по себе не является корнем доверия.

Workflow отдельно подписывает AIT classifiers и Auto MPG Ridge. Обе ветви проходят
одинаковую последовательность защищённого staging, проверки подписи и policy до
загрузки, но имеют разные строгие JSON-схемы и allowlist сериализованных типов.

```sh
cd /home/lapis/Documents/Universität/Diploma/mlsc-lab
./scripts/bootstrap
./scripts/demo
./scripts/test
./scripts/pilot
./scripts/measure --smoke
./scripts/demo-compose
```

`bootstrap` создаёт `.venv`, устанавливает 59 дистрибутивов по версиям и SHA-256
в `requirements.lock`, включая pip/setuptools/wheel, затем editable-пакет без
изоляции сборки и без повторного разрешения зависимостей. Нужен уже доступный
`python3.12`; системный Python не заменяется. Lock предназначен для CPython 3.12,
Linux x86_64 с glibc ≥ 2.34. Локально проверен Python 3.12.14; образ — Python 3.12.12.

`demo` — одна команда после bootstrap: генерирует данные, обучает две совместимые
модели, создаёт/переиспользует ключ, готовит подписанные fixtures, выполняет E1–E11
в C0/C1/C2 и строит отчёт. Всего 39 проверок. `pilot` делает два повтора (78).
Каждый запуск печатает JSON с путями `log`, `report`, `fixtures`, `protected_policy`.
Каталоги уникальны; старые журналы, модели и ключи сохраняются.

```sh
.venv/bin/python -m mlsc_lab --help
.venv/bin/python -m mlsc_lab doctor
.venv/bin/python -m mlsc_lab keygen
.venv/bin/python -m mlsc_lab data --output data/my-snapshot.csv
.venv/bin/python -m mlsc_lab train --data data/my-snapshot.csv --output build/my-training
.venv/bin/python -m mlsc_lab pack --training build/my-training --output artifacts/my-release
.venv/bin/python -m mlsc_lab sign --release artifacts/my-release
```

Имена в последнем блоке — пример последовательного ручного использования API;
при повторении используйте новые output paths. Для полностью автоматического
запуска используйте `scripts/demo`; он также создаёт политику из нашего training record.
Команды `run`/`verify` принимают `--release PATH --policy PATH`; `--public-key`
по умолчанию `trust/public.pem`. Реальные пути конкретного запуска находятся в
его `experiment.json` и JSON, напечатанном demo. `verify` не загружает модель.

```sh
.venv/bin/python -m mlsc_lab fixtures
.venv/bin/python -m mlsc_lab experiment --repetitions 2
./scripts/pilot --formal
.venv/bin/python -m mlsc_lab report --log results/raw/RUN_ID/trials.jsonl
```

`RUN_ID` обозначает существующий ID, напечатанный demo; report принимает только
существующий фактический журнал. `--formal` допускается лишь при чистой Git-ревизии.
Первые прогоны с `code_commit=null` сохраняются как developmental. Новые коммиты
не переписывают происхождение ранее обученных моделей.

После formal pilot отдельный MEASURE сравнивает одни и те же допустимые релизы
в C0/C1/C2 на трёх реальных размерах модели. Он отдельно записывает warmed
in-process и fresh-process время, median/p95/spread и legitimate policy updates:

```sh
./scripts/measure --scenario-log results/raw/FORMAL_RUN/trials.jsonl
```

Методика и честные границы измерений: [docs/MEASUREMENT_RU.md](docs/MEASUREMENT_RU.md).

Результаты `run`: exit 0 — inference, 2 — admission rejection, 1 — infrastructure
failure. Проверять нужно и exit code, и JSON по `schemas/result.json`. C2 является
режимом по умолчанию. Для исследований: `--mode C0 --research` или `--mode C1 --research`.

Операторская Linux-команда `admit` выполняет тот же единый staging → gate → load
flow, но по умолчанию печатает краткий читаемый итог. `--format json` возвращает
машинный результат; exit codes те же. Ключ, policy и request передаются отдельно
от release bundle:

```sh
.venv/bin/python -m mlsc_lab admit \
  --release artifacts/RELEASE \
  --public-key trust/public.pem \
  --policy policy/generated/RUN/current.json \
  --request configs/request.json
```

`python -m mlsc_lab.live_demo` запускает loopback-only интерфейс реального gate.
Он показывает фактические события staging, формата, подписи, policy и загрузчика
для E1/E2/E7 в C0/C1/C2. Browser endpoints не принимают filesystem paths или
команды; signing key в процессе отсутствует. Сначала fixtures готовятся отдельной
командой `live-prepare`, затем UI получает только fixtures, public key, policy и
request. Полные команды, проверяемая загрузка RT-IoT2022, строгие
allowlist меток и group-separated holdout без пересечения одинаковых
feature-векторов приведены в
[Markdown-дополнении](docs/LINUX_LIVE_DEMO_RU.md) и его
[HTML-версии](docs/LINUX_LIVE_DEMO_RU.html).

Контейнерный runner последовательно завершает signer → mutation → consumer,
проверяет exit status и фактические mounts через inspect. Сначала пробует доступный
Docker, затем существующий rootless Podman; права хоста не меняет. Выполняет E1/E2/E7.
`compose.yaml` содержит те же роли и ограничения; runner валидирует его через
`docker compose config`, а запуск делает явными OCI-командами. Обычный `compose up`
не используется, поскольку готовность сервисов не означает завершение задания.
Без доступного engine локальные тесты и отчёты остаются рабочими.

См. [что реально построено](docs/WHAT_WAS_BUILT_RU.md),
[HTML-объяснение](docs/WHAT_WAS_BUILT_RU.html), [статус](docs/status.json),
[ручные действия и ограничения](docs/MANUAL_ACTIONS_RU.md),
[контракт](docs/project-contract.md), [решения и проверенные API](docs/DECISIONS_RU.md).

Для проверки именно Docker Desktop в этой среде использовались команды:

```sh
systemctl --user start docker-desktop
DOCKER_CONTEXT=desktop-linux ./scripts/demo-compose
DOCKER_CONTEXT=desktop-linux ./scripts/check-compose
```

Runner загружает/проверяет wheels по lock на хосте, передаёт только эти публичные
пакеты как отдельный `wheelhouse` build context и устанавливает их в образ offline
с повторной проверкой hashes. Это обходит медленную загрузку пакетов внутри VM,
сохраняя изоляцию. `.local/keys` никогда не попадает в этот context.
`check-compose` использует последний успешно проверенный Docker image и независимо
выполняет роли через Compose, ожидая exit codes и проверяя mounts.
