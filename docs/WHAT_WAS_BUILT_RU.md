# Что реально построено

Лаборатория MLSC lab реализована в этом репозитории и запущена локально. Текущий
отчёт содержит **78/78 совпавших исходов**, инфраструктурных ошибок
**0**. Pytest: **167 passed**, exit **0**.
Это факты сохранённых запусков, а не обещания будущего исполнения.
Текущий local status: **implemented_verified**. Последняя попытка контейнеров:
**verified**, [лог](../results/raw/containers-20261019T193907-b017af73b91c/status.json).
Приведённый ниже успешный image — историческое свидетельство конкретного image ID;
он не удостоверяет автоматически изменённое рабочее дерево.

## Проверенные результаты

| Результат | Состояние | Фактическое доказательство |
|---|---|---|
| Полный local demo / pilot | implemented_verified | [JSONL](../results/raw/experiment-20261031T105043-ec8669716eec/trials.jsonl), [CSV](../results/reports/report-20261031T105339-171249d2cf96/trials.csv), [отчёт](../results/reports/report-20261031T105339-171249d2cf96/report.html) |
| Тесты безопасности | implemented+verified | [pytest](../results/raw/tests-20261031T112920-a848b57fe36a/pytest.txt), [test_gate.py](../tests/test_gate.py) |
| model-signing local-key smoke | implemented+verified | [sign=0 / verify=0 / tamper=1](../results/raw/backend-smoke/result.json) |
| Hash-pinned bootstrap | implemented+verified | [лог повторной установки](../results/raw/validation-initial/bootstrap.txt), [lock](../requirements.lock) |
| Сохранённые контейнеры E1/E2/E7 через docker | verified; конкретный image | [status](../results/raw/containers-20261019T193907-b017af73b91c/status.json), [mounts signer](../results/raw/containers-20261019T193907-b017af73b91c/signer-inspect.json), [mutation](../results/raw/containers-20261019T193907-b017af73b91c/mutation-inspect.json), [consumer](../results/raw/containers-20261019T193907-b017af73b91c/consumer-inspect.json) |
| Docker Engine | implemented+verified; сохранённый запуск | [диагностика](../results/raw/containers-20261019T193907-b017af73b91c/engine-diagnostics.json), [ручное действие](MANUAL_ACTIONS_RU.md) |
| Compose configuration сохранённого запуска | implemented+verified | [docker compose config](../results/raw/containers-20261019T193907-b017af73b91c/compose-config-check.json) |
| Последовательное исполнение Compose | implemented+verified | [фактический статус](../results/raw/compose-20261019t194007-c5f0fcc9543e/status.json) |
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
`d8e3c37a45dfd62618ce41dfddeb505665a5e2b0`. Старые developmental результаты сохранены.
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


# Аудит и исправления безопасности — 20 октября 2026

> Исторический аудит ниже относится к dirty source tree `f23c98d…` на base commit
> `c894df6…`. Его исправления затем зафиксированы в `5fcfa86…`. Fresh formal
> E1–E11 и MEASURE 31 октября выполнены на чистой ревизии `50304cd…`; результаты
> находятся в `experiment-20261031T100823-206e7949c89a` и
> `measure-20261031T101257-f2950a681b55`. Docker evidence этого документа остаётся
> историческим. Checklist следующего независимого review:
> [INDEPENDENT_REVIEW_RU.md](INDEPENDENT_REVIEW_RU.md).

Аудит выполнен по фактическому коду, контракту и сохранённым результатам. Исправлены
**8 групп подтверждённых дефектов**. Это ошибки защиты конфигурации staging,
проверки результатов и надёжности runners; обход C2 при соблюдении исходной модели
угроз не обнаружен. Утверждение не является доказательством отсутствия всех уязвимостей.
Все исправления оставлены в рабочем дереве; push, deployment и ротация ключей не выполнялись.

## Наблюдаемый результат

* **152 passed**, без пропущенных тестов: [полный pytest](../results/raw/tests-20261019T193605-0565ac49d566/pytest.txt).
  Сохранены прежние 128 тестов, добавлены 24 проверки в [test_review.py](../tests/test_review.py).
* Финальный `scripts/demo`: **39/39**, инфраструктурных ошибок **0**, 14 отказов и
  **0 вызовов loader при отказах**: [JSONL](../results/raw/experiment-20261019T193713-286b66a9e105/trials.jsonl),
  [статус запуска](../results/raw/experiment-20261019T193713-286b66a9e105/status.json),
  [отчёт с знаменателями](../results/reports/report-20261019T193857-54b5771be8c6/summary.json).
* Реальные Docker E1/E2/E7: [status](../results/raw/containers-20261019T193907-b017af73b91c/status.json).
  Реальный последовательный Compose: [status](../results/raw/compose-20261019t194007-c5f0fcc9543e/status.json).
  Образ `sha256:a58b72d73a62c6be0b7ea14c054b4f7c04766d61810e26823b59e70b2df354cb`.
* [Независимая проверка локальной интеграции](../results/raw/security-review-20261019T193403-8bbf5536142e/integration-audit.json)
  сопоставляет staged E2 с альтернативной моделью и её training-record; вероятности
  совпадают с альтернативным обучением и отличаются от baseline. Обе разновидности
  E7 действительно проходят подпись и загрузку в C1.
* Все **234 прежние строки** проверены заново по независимым ожиданиям: расхождений нет,
  [результат](../results/raw/security-review-20261019T193403-8bbf5536142e/historical-results-audit.json).
  Исходные журналы и прежние отчёты не переписаны.
* [Финальная сверка](../results/raw/security-review-20261019T193403-8bbf5536142e/final-checks.json)
  подтвердила неизменность metadata приватного ключа, публичного ключа, хешей всех
  прежних журналов и проверенного кода; все 72 HTML-ссылок существуют.
  [После выполнения](../results/raw/security-review-20261019T193403-8bbf5536142e/runtime-cleanup.json)
  собственные контейнеры удалены, Docker Desktop возвращён в inactive, context — default.

## Подтверждённые дефекты и регрессии

Каждая группа сначала воспроизведена падающим тестом. Проверки не отключались,
ожидания scenarios.json не менялись. Под «до» ниже понимается сохранённый фактический
pytest, а не реконструированный вывод.

| ID | До исправления и наблюдаемое последствие | Исправление и регрессия | Доказательство до |
|---|---|---|---|
| SR-01 | Staging проверял только собственные UID/0700; каталог-предок 0777 или 0770 принимался. Другой пользователь с правом записи в предка может перемещать его дочерние каталоги. Это нарушение предпосылки защищённого staging, не обход штатной конфигурации. | `open_directory(..., protected=True)` проверяет владельцев и права предков по fd. Записываемый предок отклоняется до load; sticky `/tmp` допустим только с доверенными владельцами компонентов. `test_staging_rejects_replaceable_ancestor`. | [10 падений в первой серии](../results/raw/tests-20261019T192748-c1eb834b332e/pytest.txt) |
| SR-02 | Worker мог вернуть результат C0 на запрос C2, operation=verify либо success без loader, и decoder принимал ответ. | Проверяются mode, operation и факт load для successful run. Некорректный ответ — infrastructure failure; наблюдавшийся loader=True сохраняется, а не скрывается. `test_worker_response_must_match_run_request`. | [первая серия](../results/raw/tests-20261019T192748-c1eb834b332e/pytest.txt) |
| SR-03 | Report доверял `matched`, ожиданиям внутри строки и повторным строкам. Один trial мог увеличивать знаменатель несколько раз; знаменателей фаз не было. | Пересчёт исходов и exit codes, сверка с независимым scenarios.json, запрет дубликатов ID и scenario/mode/repetition, проверка manifest и хеша сценариев. Добавлены planned/observed/missing, complete_matrix, outcome_counts, timing_samples. `test_report_*`. | [первая серия](../results/raw/tests-20261019T192748-c1eb834b332e/pytest.txt) |
| SR-04 | Ненулевой exit mutation прерывал весь experiment до записи trial. | Сбой, timeout и невозможность запуска mutation записываются как инфраструктурные ошибки; consumer не вызывается; остальные trials продолжаются. Реальный доброкачественный процесс с exit 7 воспроизводит сбой. `test_mutation_process_failure_is_recorded_for_every_trial`. | [mutation и engine](../results/raw/tests-20261019T192823-66fdfec5c70e/pytest.txt) |
| SR-05 | `--formal` проверял source перед каждым worker, но пропускал изменение во время последнего. | Финальная сверка source до отчёта. Регрессия исполняет реальные consumers и вводит контролируемое изменение ответа source_state после последнего процесса; это fault injection проверки runner, а не новый формальный benchmark. `test_formal_run_checks_source_after_last_worker`. | [formal и cleanup](../results/raw/tests-20261019T193019-77953fdfa8f4/pytest.txt) |
| SR-06 | Тайм-аут engine discovery не сохранялся; timeout команды терял её диагностику. Обычный `rm` не удалял работающий контейнер, который мог остаться после timeout. | Диагностика сохраняется и при timeout/OSError; discovery может перейти к безопасному доступному engine. Cleanup выполняется и при ошибке create, принудительно удаляет только собственное уникальное имя и не скрывает первичную ошибку. Общие helpers используются Docker runner и Compose. Регрессия cleanup реально запустила и удалила непривилегированный rootless Podman sleeper; timeout проверяется реальным локальным процессом. | [discovery](../results/raw/tests-20261019T192823-66fdfec5c70e/pytest.txt), [timeout/cleanup](../results/raw/tests-20261019T193019-77953fdfa8f4/pytest.txt) |
| SR-07 | Генератор документов писал implemented_verified даже после failed pytest и выбирал только успешные контейнерные записи. При отсутствии прежнего успеха падал. | Последняя попытка отделена от исторического успеха; failed tests/experiment не дают зелёный local status, последние Docker/Compose ошибки видны. Генератор проверен настоящим subprocess на искусственных наборах evidence. `test_documentation_does_not_hide_new_failed_runs`. | [ложный успех](../results/raw/tests-20261019T193036-da237cb4c58e/pytest.txt), [нет прежнего успеха](../results/raw/tests-20261019T193213-5c95bc0e98dd/pytest.txt) |
| SR-08 | Ошибка preparation не оставляла статуса experiment; старый успешный отчёт мог выглядеть текущим. | Собственный status.json создаётся до подготовки: running, verified, expectation_mismatch либо infrastructure_failure. Генератор учитывает последнюю попытку, даже без отчёта. Оборванный процесс оставит running, а не verified. `test_failed_preparation_leaves_experiment_status` и проверки генератора. | [preparation и устаревший отчёт](../results/raw/tests-20261019T193547-40f5fff390f4/pytest.txt) |

Все перечисленные регрессии входят в финальные **152 passed**. Для границ обработки
ошибок использовалась контролируемая подмена условий; проверки подписей, моделей,
политик и основных E1/E2/E7 выполнялись настоящими библиотеками и ключами.

## Проверенные границы без подтверждённого обхода

**До десериализации.** [consumer.consume](../src/mlsc_lab/consumer.py) выполняет staging,
общую проверку формата/входа, C1 signature/integrity, C2 policy, затем настоящий
`skops.io.load`. `loader_called=True` установлен непосредственно перед этим вызовом.
Установленный skops 0.16.0 в `get_untrusted_types` создаёт дерево аудита и не вызывает
`Node.construct`; это проверено просмотром исходника и наблюдением реального отказа
E7 без единого construct. Подозрение о ранней десериализации не подтвердилось:
[исходник границы](../results/raw/security-review-20261019T193403-8bbf5536142e/skops-audit-boundary.txt),
`test_denial_never_constructs_skops_nodes`. Пустой дополнительный allowlist остаётся
явным: неизвестный `pathlib.Path` отклоняется, обнаруженные типы не передаются в trusted.
Неизвестные, отрицательные и boolean skops protocol отклоняются до load.

**Пути и байты.** [staging.py](../src/mlsc_lab/staging.py) использует O_NOFOLLOW/O_DIRECTORY
на каждом компоненте источника, open относительно fd, O_NONBLOCK, fstat, regular-file
и nlink=1, ограничения количества/размера/суммарного копирования. Проверены symlink
на корне/предке/payload/signature, подмена между listing/open, hardlink, FIFO, socket,
лишние и скрытые файлы, изменение при копировании. После staging consumer работает
только со снимком; E10 и отдельная замена всего source directory подтверждают отсутствие
повторного чтения источника. Отдельный verify не авторизует будущий run. Защита
путей назначения теперь дополнительно отклоняет небезопасных предков staging.

**Подпись и конфигурация.** Payload — ровно четыре flat-файла, signature.json отделена.
Закрытый набор файлов действует независимо от backend ignore rules. Backend явно
получает `--no-ignore-git-paths` и `--no-ignore_unsigned_files`; signed resources должны
покрывать точные имена. Проверена мутация каждого payload-файла. Ключ берётся из
отдельного consumer path, не из signature hint; политика provisioned из собственного
trusted training-record вне disposable storage. C2 остаётся default CLI/API; C0/C1
требуют явного research. Некорректная policy даёт инфраструктурную ошибку, неизвестные
версии/поля/типы, duplicate JSON keys, NaN/Infinity и overflow — отказ до загрузки.
Неопределённый backend rejection остаётся SIGNATURE_OR_INTEGRITY_INVALID; timeout
не записывается как обнаруженная атака.

**Provenance.** Обучение хеширует сохранённые данные, фиксирует source до/после обучения
и отказывается при изменении. Pack сверяет model/schema/lock и provenance с записью
обучения; policy создаётся в доверенной подготовке. Null commit не wildcard. В новых
запусках фактический HEAD — `c894df605eb381185c57c0a9b9132bf23bc9ca4c`, dirty=true,
developmental=true, tree digest `f23c98d46f5cb75778b94be51f15c07382d9365e6610a1d43801b0f886335ea2`.
Новые результаты не обозначены clean/formal. В образе нет Git: runtime source честно
имеет commit=null; host training identity сохранена. Старые модели не переименованы
новой ревизией. Подписанная ложь trusted builder в E11 по-прежнему принимается согласно
заранее заданному ожиданию — это предел доверия, не обнаружение poisoning.

**Контейнеры.** Новый образ действительно собран из 59 hash-verified wheels; private key
не входит ни в исходный context, ни в dependency context/COPY. В каждом job выполнены
проверки отсутствия `/app/.local`, `/app/trust`, `/app/.git`. Signer получает private key
readonly; mutation имеет единственный bind `/artifacts:rw`, без ключа, trust, policy,
staging; consumer имеет readonly storage/trust/policy и отдельные writable staging/results.
Inspect проверяет реальные mounts, non-root, read-only root, cap-drop ALL,
no-new-privileges и network none. Задания завершались по очереди; exit codes проверены.
[Сводка inspect и шести результатов consumer](../results/raw/security-review-20261019T193403-8bbf5536142e/container-audit.json).
Для Docker и Compose дополнительно сохранены E1-C0, E2-C0, E7-C1; они не меняют default C2.

**Отчёт и время.** Ожидания scenarios.json сохранены. Новые trials schema-validated,
реальный process exit проверяется вместе с JSON. Argparse exit 2, crash и timeout
не являются admission rejection. План из manifest — 39, наблюдений — 39, отсутствует 0.
Число загрузок C0/C1/C2 — 13/8/4; подпись измерена в 13 C1 и 13 C2, policy в 8 C2.
Медианы фаз включают все исходы, дошедшие до этой фазы; null исключён с явным
знаменателем timing_samples. Total — время consume, без запуска/import worker;
вызов backend входит в signature_integrity. Для отдельного импортированного JSONL
без manifest число плановых ячеек может быть только выведено из наблюдаемых repetition;
для подтверждения полноты запуска нужно сохранять experiment.json вместе с логом.

## Остаточные ограничения и ручные действия

* Модель угроз из [контракта](project-contract.md) не расширена: root/host compromise,
  изменение защищённого consumer/policy/key, компрометация зависимости и нечестный
  trusted builder не покрываются. Проверка типа/подписи не доказывает честность модели.
* Локальный mutation subprocess того же UID — доверенный генератор benign fixture,
  **не sandbox**: отсутствие ключа в argv не запрещает ему читать файлы этого UID.
  Изоляция недоверенной роли продемонстрирована именно контейнерными mounts.
* Trusted training-record, выбранные CLI пути key/policy, training workspace и защищённый
  staging остаются предпосылками доверия. Упаковка не обещает защиту от параллельного
  нечестного изменения trusted build. Режимы C0/C1 предназначены для лаборатории.
* File/ZIP bounds ограничивают входные байты, но не являются полной квотой RSS/CPU
  интерпретатора или доказательством безопасности всех возможных skops-графов.
  Проверена локальная Linux-система; другие платформы и файловые системы не проверялись.
* Формальный benchmark на новой чистой ревизии не запускался: рабочее дерево намеренно
  сохранено с исправлениями, без нового commit. Это не блокирует проверенный developmental demo.

**Внешних блокеров и обязательных ручных действий нет.** Для повторения из корня проекта:
`./scripts/test`, `./scripts/demo`; для Docker после штатного запуска пользовательского
Docker Desktop — `DOCKER_CONTEXT=desktop-linux ./scripts/demo-compose`, затем
`DOCKER_CONTEXT=desktop-linux ./scripts/check-compose`. Они создают новые evidence directories.
Ни системные группы/права socket, ни настройки безопасности хоста не менялись.


# Закрытие независимого аудита 31 октября 2026

Измерения относятся к чистой ревизии
`d8e3c37a45dfd62618ce41dfddeb505665a5e2b0`. Последние validation/reporting
исправления находятся в final validation code `0b6f605`; они не меняют consumer, staging,
policy, release bytes или измеряемые timing boundaries, поэтому полный benchmark
не повторялся. Старый запуск ревизии `50304cd`
и архив `mlsc-lab-handoff-50304cd-final.tar.gz` сохранены без изменений; их
известные методические ограничения не исправляются задним числом.

| Finding | Исправление | Regression / фактическое evidence |
|---|---|---|
| Порядок режимов был связан с моделью | `_schedule` использует стабильный индекс модели; raw хранит `variant_position` и `mode_position` | `test_measurement_schedule_balances_each_mode_position_for_each_model`; в новом raw 54 position cells, в каждой count=10 |
| Legitimate rejection прерывал run до записи | `_in_process(..., require_allowed=False)` и `legitimate_observation` сохраняют success/rejection/infra | `test_legitimate_rejection_and_infrastructure_are_recorded_separately`; новый run содержит 30 success, 0 rejection, 0 infra |
| В каждой строке показывался общий 0/30 | `false_rejection_summary` и report используют per-variant denominator | Новый summary/report: small 0/15, medium 0/10, large 0/5; общий 0/30 |
| `document-evidence` смешивал experiment и measurement summary | Оба summary имеют `report_type`; selector выбирает типы независимо | `test_documentation_does_not_hide_new_failed_runs`; fresh final suite: 167 passed |
| В HANDOFF была отсутствующая `policy/current.json` | Команда использует `evidence/policy/formal-current.json` | Путь проверяется при сборке нового handoff; старый архив остаётся историческим |
| MLP provenance противоречила estimator | Provenance v2 разделяет `data_config` и единственный авторитетный `model_spec` | `test_provenance_v2_has_separate_data_and_authoritative_estimator_config`; MLP raw: max_iter=20, C=null; legacy v1 остаётся читаемым |
| Не-UTF-8 lock становился infrastructure failure | Явный UTF-8 decode переводит ошибку в `INVALID_LOCK_FORMAT` | `test_non_utf8_lock_is_an_admission_rejection_before_load`; loader=false |
| MEASURE принимал неполную/чужую formal matrix | Требуются verified/formal, полная матрица, 0 infra, 0 loader on denial и точное равенство expected source для status, manifest и `result.source` каждой строки | `test_formal_attachment_requires_complete_verified_matching_source` содержит отрицательную row-mismatch регрессию; сохранённые 78 строк независимо сверены с `d8e3c37` |
| MANUAL_ACTIONS мог печатать успех при failed/missing evidence | Success-текст требует существующие verified test status, formal status, formal summary и MEASURE summary/status; иначе перечисляются конкретные пробелы | `test_documentation_requires_every_mandatory_evidence` таблично удаляет каждый обязательный evidence; также проверены failed tests/experiment и полный success; fresh final suite 167 passed |
| Неясное объяснение ownership staging | Контексты sandbox/host документированы отдельно | `STAGING_CONTEXT_RU.md`; исторический успех не переименован в доказательство идентичного контекста |

Новый formal-run:
`results/raw/experiment-20261031T105043-ec8669716eec/trials.jsonl`, SHA-256
`508421fb3a07042d919592f7e0c015e5400de9ca739b2c9503ccaf5276e29236`.
78/78 совпадений, 50 success, 28 admission rejection, 0 infrastructure failure,
0 loader-вызовов при отказах.

Новый MEASURE:
`results/raw/measure-20261031T105453-120f289aa0b9/performance.jsonl`, SHA-256
`ca6d2a8272ef4befb09b694381ceb3975b10d12d2d8c83e113ade36572d8edb0`.
Все 540 trial cells уникальны; 18 model/mode/execution групп имеют по 30 строк;
для каждой model/mode/execution позиции распределены 10/10/10. Независимо
пересчитанные median и nearest-rank p95 small/warmed/C0 совпали с summary.

Остаточные границы: Docker/Podman не запускались для этой ревизии; same-host не
равен второй машине; advisory review зависимостей неполный; синтетические модели
не доказывают качество IDS; dishonest trusted builder, root/host compromise и
production key lifecycle остаются вне модели/объёма.

Fresh validation final source: `results/raw/tests-20261031T112920-a848b57fe36a/` —
167 passed. Это тесты final validation/reporting code; Podman cleanup test в этом
запуске также прошёл на доступном локальном окружении.
performance raw и formal execution остаются неизменяемым evidence `d8e3c37`.


# Собственный код и сторонние зависимости

Собственный пакет проекта — `mlsc-lab 0.1.0`. Собственный вклад: admission gate,
consumer-owned policy, descriptor-relative staging, orchestration C0/C1/C2,
сценарный/измерительный runner, классификация исходов и evidence/reporting.
Проект не реализует собственные алгоритмы ML или криптографические примитивы.

| Назначение | Сторонний компонент |
|---|---|
| EC P-256 key generation и PEM | `cryptography 50.0.2` |
| Подпись/проверка payload | CLI `model-signing 1.1.1` и его Sigstore stack |
| Сериализация, type audit, load | `skops 0.16.0` |
| LogisticRegression, MLP, scaler, split, synthetic data | `scikit-learn 1.9.1` |
| Численные массивы | `numpy 2.5.4`, далее SciPy и другие зависимости |
| JSON Schema | `jsonschema 4.26.0` |
| Тесты | `pytest 9.1.1` |
| Markdown → HTML | `markdown-it-py 4.2.0` |
| Установка/сборка | `pip 26.2.1`, `setuptools 84.0.0`, `wheel 0.48.0` |

`requirements.lock` содержит 59 точных версий и 59 SHA-256; его SHA-256 —
`db98361e9b3491f86ce2149835105493841f624b0c546687f265027ac1b45587`.
Это фиксирует выбранные байты, но не доказывает их безопасность.

## Локально сверенные wheel-файлы

Ниже SHA-256 локальных pure-Python wheel-файлов совпал с SHA-256 конкретного файла
на официальной странице PyPI указанной версии:

| Файл | SHA-256 |
|---|---|
| `model_signing-1.1.1-py3-none-any.whl` | `98eeb28bad960d7a3728045d0d3e424afcaba1740792c6d31a6afbc269bf28e7` |
| `jsonschema-4.26.0-py3-none-any.whl` | `d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce` |
| `pytest-9.1.1-py3-none-any.whl` | `37a86b45efb9a47a61a36449063e8e18d0cab3161329fc099eb21783169c4f0c` |
| `pip-26.2.1-py3-none-any.whl` | `71138adf1f4ca900cdb7d289c21b7494329f2332b6d85f0e1c42108c0384ed3e` |
| `wheel-0.48.0-py3-none-any.whl` | `3217dcc807155e45db462d7ef2431f5ddda0d7273b700d05a67b271ceb1287ab` |
| `markdown_it_py-4.2.0-py3-none-any.whl` | `9f7ebbcd14fe59494226453aed97c1070d83f8d24b6fc3a3bcf9a38092641c4a` |
| `setuptools-84.0.0-py3-none-any.whl` | `51a52592b3b99e102b609654876bd65f19f999935166d1352678931132b0c670` |

Для `model-signing 1.1.1` PyPI указывает Sigstore/model-transparency GitHub Actions
attestation для release commit `49285522a7dfe1ae6ae51f9db2b183029727325a`, но
attestation здесь криптографически заново не проверялась. Metadata пакета содержит
`Development Status :: 3 - Alpha`; это существенное ограничение зрелости.

## Ограниченный advisory review

Внешний read-only review проверил отдельные известные advisories: используемые
`skops 0.16.0`, `cryptography 50.0.2`, `sigstore 4.5.0`, `requests 2.34.2` и
`urllib3 2.8.0` находятся выше указанных fixed versions для рассмотренных
GHSA. Это не полный SCA всех 59 зависимостей, не проверка отсутствия будущих CVE,
не анализ транзитивного кода и не доказательство отсутствия malware. Для
`markdown-it-py 4.2.0` и `setuptools 84.0.0` PyPI provenance/Trusted Publishing
не указаны; из этого нельзя выводить ни компрометацию, ни безопасность.

Полная проверка advisories, происхождения всех platform-specific wheels и политика
обновления lock с регрессионными тестами остаются отдельной внешней задачей.


# Контексты проверки staging

Исторический архив содержал неудачную попытку под `/tmp` и успешные результаты
`0/2/2` в проектном `.local`, но не сохранил достаточный снимок ownership обоих
execution contexts. Поэтому старый успех не считается объяснённым одной сменой пути.

31 октября 2026 выполнены две read-only проверки одной и той же командой:

```sh
id
stat -c '%n uid=%u gid=%g mode=%a' / /tmp /home \
  /home/lapis/Documents/Universität/Diploma/mlsc-lab \
  /home/lapis/Documents/Universität/Diploma/mlsc-lab/.local
```

В sandbox context процесс имел UID/GID 1000/1000, но `/`, `/tmp` и `/home`
отображались владельцем UID/GID 65534/65534. Это приводит к
`UNPROTECTED_STAGING_ANCESTOR`, потому что корень не принадлежит root или consumer.

В явно разрешённом host execution context тот же процесс имел UID/GID 1000/1000 и
SELinux context `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`; `/`, `/tmp`
и `/home` принадлежали root (UID/GID 0/0), а project и `.local` — lapis
(UID/GID 1000/1000). Это объясняет, почему строгая ancestor-проверка может дать
разный результат без изменения кода.

Новая handoff-проверка должна сохранять команду, context label, UID/GID и stat до
каждого E1/E2/E7 запуска. Same-host host-context успех не является second-machine
или sandbox-context воспроизведением.
