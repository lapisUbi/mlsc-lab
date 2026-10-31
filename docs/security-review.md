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
