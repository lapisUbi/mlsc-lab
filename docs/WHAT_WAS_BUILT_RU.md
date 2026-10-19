# Что реально построено

Лаборатория MLSC lab реализована в этом репозитории и запущена локально. Текущий
отчёт содержит **78/78 совпавших исходов**, инфраструктурных ошибок
**0**. Pytest: **128 passed**, exit **0**.
Это факты сохранённых запусков, а не обещания будущего исполнения.

## Проверенные результаты

| Результат | Состояние | Фактическое доказательство |
|---|---|---|
| Полный local demo / pilot | implemented+verified | [JSONL](../results/raw/experiment-20261019T191122-e4e2fcc78d4f/trials.jsonl), [CSV](../results/reports/report-20261019T191554-938bd5ec5718/trials.csv), [отчёт](../results/reports/report-20261019T191554-938bd5ec5718/report.html) |
| Тесты безопасности | implemented+verified | [pytest](../results/raw/tests-20261019T185857-235477f8c8ce/pytest.txt), [test_gate.py](../tests/test_gate.py) |
| model-signing local-key smoke | implemented+verified | [sign=0 / verify=0 / tamper=1](../results/raw/backend-smoke/result.json) |
| Hash-pinned bootstrap | implemented+verified | [лог повторной установки](../results/raw/validation-initial/bootstrap.txt), [lock](../requirements.lock) |
| Контейнеры E1/E2/E7 через docker | implemented+verified | [status](../results/raw/containers-20261019T191123-568ece72def6/status.json), [mounts signer](../results/raw/containers-20261019T191123-568ece72def6/signer-inspect.json), [mutation](../results/raw/containers-20261019T191123-568ece72def6/mutation-inspect.json), [consumer](../results/raw/containers-20261019T191123-568ece72def6/consumer-inspect.json) |
| Docker Engine | implemented+verified | [диагностика](../results/raw/containers-20261019T191123-568ece72def6/engine-diagnostics.json), [ручное действие](MANUAL_ACTIONS_RU.md) |
| Compose configuration | implemented+verified | [docker compose config](../results/raw/containers-20261019T191123-568ece72def6/compose-config-check.json) |
| Последовательное исполнение Compose | implemented+verified | [фактический статус](../results/raw/compose-20261019t191421-d8dc2fed6543/status.json) |
| Реальные intrusion detection / произвольное poisoning / backdoors / dishonest builder / host-root compromise | out-of-scope | [контракт и модель угроз](project-contract.md) |

## От данных до допуска

[build.data / build.train / build.pack](../src/mlsc_lab/build.py) создают фиксированный
CSV (2000 строк, 10 числовых признаков, seed 41), читают именно сохранённые байты,
хешируют их и обучают StandardScaler + LogisticRegression. Stratified split seed 42
предшествует обучению scaler; test_size=0.25. Сравниваются predictions и predict_proba
до и после skops на [фиксированном запросе](../configs/request.json).
Точность на synthetic holdout хранится в training-record и не является результатом
на реальных атаках. [Тест снимка/упаковки](../tests/test_gate.py):
`test_dataset_exact_snapshot_reproducible`, `test_pack_does_not_relabel_or_accept_changed_outputs`.

Релиз содержит `payload/model.skops`, `input_schema.json`, `provenance.json`,
`requirements.lock`; `signature.json` вынесен за payload. Provenance сохраняет
фактическую source identity обучения, хеш данных, lock, параметры, builder/run/release
IDs и хеши training outputs. `pack` сверяет training-record и байты файлов.
[JSON Schema](../schemas/provenance.json) запрещает дополнительные поля, неизвестную
версию и неверные типы; [common.parse_json](../src/mlsc_lab/common.py) дополнительно
запрещает повторные ключи, NaN/Infinity и переполнение до infinity.

[crypto.keygen / crypto.backend](../src/mlsc_lab/crypto.py) используют cryptography
EC P-256 и настоящий model-signing 1.1.1. Лабораторный ключ находится в
`.local/keys/private.pem` (0600), публичный — [trust/public.pem](../trust/public.pem).
Повторный запуск сохраняет ключи, неполная/несовпадающая пара даёт ошибку.
Приватный ключ исключён [.gitignore](../.gitignore) и [.dockerignore](../.dockerignore),
не включён в релиз или образ. Секреты не требуются mutation/consumer.

[staging.stage](../src/mlsc_lab/staging.py) покомпонентно открывает каталоги через
O_NOFOLLOW/O_DIRECTORY, читает через dir_fd и O_NONBLOCK, проверяет fstat/nlink,
ограничивает имена, число файлов, размеры и суммарные байты. Закрытый набор файлов
отклоняет скрытые/лишние записи, каталоги, симлинки, hardlinks, FIFO и sockets.
Стандартные лимиты: файл 2 MiB, всего 8 MiB, до 5 файлов; ZIP — до 128 членов,
распаковано до 8 MiB. Приватный staging 0700, владелец — текущий потребитель.
Поддерживаемая платформа — Linux; перенос гарантий на Windows/macOS не заявлен.
Пользователь того же UID вне контейнера считается доверенным; контейнерные роли
изолируются mounts. Корневой доступ и компрометация consumer вне модели угроз.

[consumer.consume](../src/mlsc_lab/consumer.py) — один путь для всех режимов.
C0 пропускает только криптографию и policy, C1 добавляет pinned-key подпись и
целостность, C2 добавляет policy и является default. C0/C1 требуют `--research`.
Формат, ZIP bounds, вход и staging общие. Загрузка всегда идёт из того же снимка;
источник после проверки не открывается. `loader_called=True` ставится непосредственно
перед `skops.io.load`. Проверенный дополнительный allowlist пуст: типам из
`get_untrusted_types` автоматически не доверяют. `verify` не авторизует последующий run.

[build.provision_policy](../src/mlsc_lab/build.py) вызывается из доверенной подготовки
на основании нашего training-record. Политики основных запусков находятся в
`policy/generated/<run_id>/`, вне disposable release storage. Проверяются model_id,
release allowlist, dataset, builder, точный input schema, lock и source identity.
Для clean runs требуются approved commit и source digest; developmental policy
явно закрепляет digest, null commit не работает как wildcard. E9 получает отдельную
заранее подготовленную политику, автоматического принятия обновлений нет.

## Что показывают сценарии

[Независимо заданные ожидания](../experiments/scenarios.json),
[trusted fixtures](../src/mlsc_lab/fixtures.py), [мутации без key API](../src/mlsc_lab/mutation.py),
[реальные сценарные тесты](../tests/test_gate.py).

| Сценарий | Ожидание C0 / C1 / C2 |
|---|---|
| E1 разрешённый релиз | allow / allow / allow |
| E2 другая корректная совместимая модель, старая подпись | allow / reject / reject |
| E3 валидная provenance изменена после подписи | allow / reject / reject |
| E4 модель + самодельный checksum вместо подписи | allow / reject / reject |
| E5 отсутствие подписи; отдельно чужой ключ | allow / reject / reject |
| E6 trusted signature, запрещённый model_id | allow / allow / reject |
| E7 отдельно dataset и source digest | allow / allow / reject |
| E8 старый подписанный release исключён policy | allow / allow / reject |
| E9 новое обучение и отдельно одобренная policy | allow / allow / allow |
| E10 исходное хранилище изменено после staging | allow / allow / allow; общий staged snapshot |
| E11 trusted builder подписывает ложную provenance | allow / allow / allow; предел доверия |

E11 не обозначает обнаружение poisoning: подпись удостоверяет происхождение
заявления, а не его правдивость. Замена модели в E2 меняет predict_proba; C0 загружает
её как валидную модель. E10 проверяет общий механизм staging, а не дополнительную
защиту C2. Тесты также моделируют symlink substitution между listing/open,
изменение при копировании и замену всего source directory после staging.

## Журналы, воспроизводимость и контейнеры

[experiment.experiment / decode_worker / report](../src/mlsc_lab/experiment.py)
запускают mutation и consumer отдельными процессами. Проверяются JSON по
[result schema](../schemas/result.json), [trial schema](../schemas/trial.json) и реальные
exit codes: 0 success, 2 admission rejection, 1 infrastructure failure. Argparse,
crash и timeout не становятся «обнаруженными атаками». Сохраняются run/trial IDs,
ожидания/факты, reason, loader flag, source state, package environment, release/config
digests, размеры, монотонные timings. Более ранний trial format допускает отсутствие
дополнительных before/after storage hashes; новые E10 записывают оба.

Последний отчёт: developmental=False; commits:
`80dc12d45568b33d40d74ccdf04c6190e400339e`. Старые developmental результаты сохранены.
`--formal` проверяет чистоту ревизии до подготовки и во время эксперимента. Речь о
пилоте из 78 наблюдений: статистические выводы о производительности не заявлены.
Отдельных времён signature и hashing backend не предоставляет; записан совместный
signature_integrity, недоступные части равны null. Отчёты строятся только из JSONL.

[Dockerfile](../Dockerfile), [compose.yaml](../compose.yaml),
[containers.run](../src/mlsc_lab/containers.py) и [container_job.main](../src/mlsc_lab/container_job.py)
используют базовый образ `docker.io/library/python:3.12.12-slim-bookworm@sha256:2986c55feb36e6cae00fa1fefb454283e4b33f35e75ff8bdd123b134130be301`; фактический base ID:
`sha256:2986c55feb36e6cae00fa1fefb454283e4b33f35e75ff8bdd123b134130be301`. Non-root jobs, read-only rootfs, cap_drop ALL,
no-new-privileges, network none. Только signer получает private key readonly;
mutation получает лишь disposable storage writable; consumer получает storage,
public key и policy readonly, отдельные staging/results writable. Нет socket,
privileged mode или full-repository mount. Inspect проверяет фактические mounts.
Каждый job завершается до следующего. Wheels передаются отдельным build context,
содержат только пакеты с хешами из lock; установка внутри образа выполняется offline
с --require-hashes. Ни .local/keys, ни весь .local в context не передаются.
[scripts/check-compose](../scripts/check-compose) отдельно проверяет те же задания через
Compose с ожиданием завершения и проверкой mounts. В образе без Git consumer source commit=null,
developmental=true; исходная host training provenance не переименовывается.

## Входные команды и границы

[README](../README.md) содержит проверенные команды bootstrap/demo/test/pilot/demo-compose
и все публичные subcommands `python -m mlsc_lab`. [Решения/API](DECISIONS_RU.md),
[машиночитаемый статус](status.json), [ручные действия](MANUAL_ACTIONS_RU.md).
Прототип не включает Kubernetes, MLflow, cloud, web UI, LLM training, production KMS,
управление отзывом ключей, внешнюю публикацию или защиту от root.
