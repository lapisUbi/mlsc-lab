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
