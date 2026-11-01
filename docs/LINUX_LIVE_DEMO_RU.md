# Дополнение: Linux CLI, live-demo и RT-IoT2022

Дата: 2026-11-01. Это дополнение не заменяет ранее выданное руководство и не
переопределяет старые measured results. Все показанные новые каталоги должны иметь
новый идентификатор запуска.

## 1. Фактический допуск выпуска

Команда `admit` требует пять независимых входов: release bundle, доверенный public
key, доверенную policy, request и приватный staging. Release не является источником
доверия для ключа или policy. C2 включён по умолчанию.

```sh
cd /home/lapis/Documents/Universität/Diploma/mlsc-lab
.venv/bin/python -m mlsc_lab admit \
  --release artifacts/RUN/logistic-release \
  --public-key data/external/rt-iot2022/public.pem \
  --policy policy/generated/RUN/logistic.json \
  --request build/rt-iot2022-logistic/request.json \
  --staging .local/rt-iot-staging
```

Для автоматизации добавьте `--format json`. Exit 0 означает допуск и inference,
exit 2 — штатный отказ до загрузчика, exit 1 — инфраструктурную ошибку. Никогда не
интерпретируйте crash/argparse exit 2 как обнаружение атаки. C0/C1 доступны только
с `--research`; это сравнительные учебные режимы.

## 2. Live-demo

Подготовка подписанных fixtures — отдельный trusted builder step. Она использует
private key, но не копирует его в каталог UI:

```sh
.venv/bin/python -m mlsc_lab live-prepare \
  --training build/rt-iot2022-mlp \
  --alternate-training build/rt-iot2022-logistic \
  --private-key .local/keys/RUN/private.pem \
  --public-key data/external/rt-iot2022/public.pem \
  --output artifacts/RUN/live-mlp
```

Запуск интерфейса:

```sh
.venv/bin/python -m mlsc_lab.live_demo \
  --fixtures artifacts/RUN/live-mlp \
  --policy-root artifacts/RUN/live-mlp/policies \
  --public-key artifacts/RUN/live-mlp/trust/public.pem \
  --request build/rt-iot2022-mlp/request.json \
  --staging .local/live-mlp-staging \
  --run-root results/raw/live-ui-mlp \
  --port 8765
```

Откройте напечатанный адрес `http://127.0.0.1:8765/`. Доступны:

- E1: легитимный подписанный выпуск;
- E2: модель заменена после подписи;
- E7: подпись корректна, но dataset provenance запрещён policy;
- C0: только формат и load, учебный небезопасный baseline;
- C1: подпись и целостность, но без policy;
- C2: подпись, provenance policy и только затем load.

Интерфейс выводит события реального `consume()`, а не декоративные задержки. Один
job выполняется одновременно; повторный запуск получает HTTP 409. Cancel проверяется
между фазами и даёт инфраструктурный `CANCELLED`, но никогда не превращает отказ в
допуск. Закрытие вкладки не оставляет браузеру ключ или capability: signing key в
сервер не передаётся. Сервер привязан только к `127.0.0.1`, проверяет Host, Origin,
CSRF token, размер и строгий JSON; web API не принимает пути или shell-команды.

Headless-проверка того же backend:

```sh
.venv/bin/python -m mlsc_lab.live_smoke \
  --fixtures artifacts/RUN/live-mlp \
  --policy-root artifacts/RUN/live-mlp/policies \
  --public-key artifacts/RUN/live-mlp/trust/public.pem \
  --request build/rt-iot2022-mlp/request.json \
  --staging .local/live-smoke-mlp-staging \
  --run-root results/raw/live-smoke-mlp-runs \
  --output results/raw/LIVE_SMOKE_ID
```

## 3. Публичный dataset

Выбран RT-IoT2022 из UCI Machine Learning Repository: бинарная лабораторная задача
«normal/attack», официальный архив около 3,3 MiB, лицензия CC BY 4.0, DOI
`10.24432/C5P338`. Источник: <https://archive.ics.uci.edu/dataset/942/rt-iot2022>.
CICIDS2017 не скачивался, поскольку официальный download требовал заполнить форму
с персональными данными. Никакого соглашения или регистрации за пользователя не
выполнялось.

```sh
.venv/bin/python -m mlsc_lab cyber-fetch \
  --output data/external/rt-iot2022-v2/rt-iot2022.zip \
  --record data/external/rt-iot2022-v2/acquisition.json

.venv/bin/python -m mlsc_lab cyber-prepare \
  --archive data/external/rt-iot2022-v2/rt-iot2022.zip \
  --acquisition-record data/external/rt-iot2022-v2/acquisition.json \
  --output data/external/rt-iot2022-v2/sample-balanced-20000.csv \
  --record data/external/rt-iot2022-v2/dataset-record.json \
  --seed 20261101 --per-class 10000
```

`cyber-fetch` разрешает только рассмотренный HTTPS-объект UCI, ограничивает размер,
сверяет ожидаемый SHA-256 и записывает фактические времена начала/окончания,
конечный URL и доступные HTTP-заголовки. Произвольный локальный ZIP можно передать
в `cyber-prepare`, но его происхождение будет честно отмечено как
`unverified_local_input`: ссылка, DOI и лицензия остаются библиографической ссылкой
на dataset, а не доказательством происхождения файла.

`cyber-prepare` не извлекает произвольные пути: разрешён ровно один member
`RT_IOT2022`, запрещены symlink/лишние members, архив >5 MiB, member >64 MiB и
compression ratio >20. CSV читается как данные, не исполняется. Выбраны 10 числовых
flow-признаков; `Attack_type` превращается в normal=0/attack=1 только по явным
allowlist известных normal- и attack-меток. Пустые, неизвестные и отсутствующие
метки, NaN, infinity и нечисловые значения приводят к строгому отказу. Используется
per-class reservoir sample с фиксированным seed и последующей детерминированной
перестановкой.

```sh
.venv/bin/python -m mlsc_lab cyber-train --algorithm logistic_regression \
  --data data/external/rt-iot2022-v2/sample-balanced-20000.csv \
  --dataset-record data/external/rt-iot2022-v2/dataset-record.json \
  --output build/rt-iot2022-group-COMMIT/logistic

.venv/bin/python -m mlsc_lab cyber-train --algorithm mlp_classifier \
  --data data/external/rt-iot2022-v2/sample-balanced-20000.csv \
  --dataset-record data/external/rt-iot2022-v2/dataset-record.json \
  --output build/rt-iot2022-group-COMMIT/mlp
```

Новый split детерминированно разделяет группы по точному 10-признаковому вектору:
одинаковый вектор не может попасть одновременно в train и test. Группы с
противоречащими друг другу метками целиком исключаются и считаются в provenance.
Это label-dependent предварительная фильтрация: нулевое пересечение относится к
заранее очищенной выборке и не означает устранение всех возможных видов leakage.
Фактические размеры train/test, число групп, seed и нулевое пересечение записываются
в `training-record.json`. `StandardScaler.fit()` вызывается только внутри Pipeline
на train; test не участвует в fit. Quality metrics отделены от security admission
timings. Старый random-row эксперимент сохранён как исторический baseline; его
метрики нельзя считать независимой проверкой, поскольку в test были векторы,
совпадающие с train. Поддерживаются
только `LogisticRegression` и `MLPClassifier`; MLP использует явно просмотренный
skops type `AdamOptimizer`. Остальные неизвестные типы отклоняются.

## 4. Границы результата

Gate доказывает целостность, подпись и совпадение разрешённых provenance claims,
но не доказывает отсутствие backdoor или data poisoning. E11 остаётся явным
ограничением: доверенный builder способен подписать вредоносную модель и разрешённые
claims. RT-IoT2022 — исследовательский IoT dataset, а не production network capture;
его holdout-метрики не являются оценкой production detection rate. Даже новый
group split проверяет только отсутствие точных повторов векторов: он не доказывает
обобщение между устройствами, сессиями, временными периодами или сетями и не
исключает иные виды утечки данных.
