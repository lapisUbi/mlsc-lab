# Что реально построено

Лаборатория MLSC lab реализована и исполнена локально на Fedora. Актуальная
измеряемая ревизия `50304cd497d264a4af3d209dc7f4b0582c277726`: formal E1–E11
**78/78**, инфраструктурных ошибок **0**; pytest **153 passed**, один реальный
Podman cleanup test исключён. Отдельный MEASURE содержит **540/540** performance
observations и **0/30** false rejections для legitimate policy updates.
Это факты fresh запусков 31 октября, а не обещания будущего исполнения.

Docker/Compose для `50304cd…` **не исполнялись**. Сохранённые Docker/Compose
результаты 19–20 октября относятся к конкретным старым image/source identities и
не удостоверяют текущую ревизию. Старый `docs/status.json` из вложений, целевая
HTML-архитектура до реализации и developmental evidence `c894df6/f23c98d…`
сохранены как история, но не заменяют текущие fresh результаты.

## Проверенные результаты

| Результат | Состояние | Фактическое доказательство |
|---|---|---|
| Formal E1–E11 | implemented+verified | [78 raw trials](../results/raw/experiment-20261031T100823-206e7949c89a/trials.jsonl), [summary](../results/reports/report-20261031T101124-88b73b0218e0/summary.json) |
| Тесты безопасности | implemented+verified locally | [153 passed, 1 deselected](../results/raw/tests-20261031T102535-32b22fe8eb52/pytest.txt), [test_gate.py](../tests/test_gate.py), [test_review.py](../tests/test_review.py) |
| MEASURE allowed releases | implemented+verified locally | [540 raw rows](../results/raw/measure-20261031T101257-f2950a681b55/performance.jsonl), [summary](../results/reports/measure-20261031T101257-f2950a681b55/summary.json), [HTML](../results/reports/measure-20261031T101257-f2950a681b55/report.html) |
| Legitimate releases/policy updates | implemented+verified locally | [0/30 false rejections](../results/raw/measure-20261031T101257-f2950a681b55/legitimate-updates.jsonl) |
| model-signing local-key smoke | implemented+verified | [sign=0 / verify=0 / tamper=1](../results/raw/backend-smoke/result.json) |
| Hash-pinned bootstrap | implemented+verified | [лог повторной установки](../results/raw/validation-initial/bootstrap.txt), [lock](../requirements.lock) |
| Сохранённые контейнеры E1/E2/E7 через docker | historical verified image; current revision unverified | [historical status](../results/raw/containers-20261019T193907-b017af73b91c/status.json), [mounts signer](../results/raw/containers-20261019T193907-b017af73b91c/signer-inspect.json), [mutation](../results/raw/containers-20261019T193907-b017af73b91c/mutation-inspect.json), [consumer](../results/raw/containers-20261019T193907-b017af73b91c/consumer-inspect.json) |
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

Последний отчёт: developmental=True; commits:
`c894df605eb381185c57c0a9b9132bf23bc9ca4c`. Старые developmental результаты сохранены.
`--formal` проверяет чистоту ревизии до подготовки и во время эксперимента. Речь о
пилоте из 39 наблюдений: статистические выводы о производительности не заявлены.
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
* Формальный локальный MEASURE выполнен на чистой ревизии `50304cd…`, но только на
  одном Fedora host и синтетической задаче. Это descriptive benchmark без claims
  статистической значимости или production throughput.
* Реальный Podman cleanup test исключён, Docker/Compose exact revision не запускались.
  Старые container flags относятся к разным evidence paths: container record может
  иметь `compose_runtime_executed=false`, а отдельный Compose status подтверждает
  последовательный старый запуск; ни один из них не переносится на `50304cd…`.

Для локального повторения: `./scripts/test`, `./scripts/pilot --formal`, затем
`./scripts/measure --scenario-log results/raw/FORMAL_RUN/trials.jsonl`.
Проверенный handoff archive и два разных workflow описаны в
[HANDOFF_RU.md](HANDOFF_RU.md); карта claims/evidence — в
[EVIDENCE_MAP_RU.md](EVIDENCE_MAP_RU.md).
Оставшиеся внешние/authority-зависимые действия перечислены в
[MANUAL_ACTIONS_RU.md](MANUAL_ACTIONS_RU.md). Ни системные группы/права socket,
ни настройки безопасности хоста не менялись.
