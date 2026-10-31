# Карта доказательств

| Утверждение | Код | Тест/данные | Граница |
|---|---|---|---|
| Отказ происходит до десериализации | `consumer.consume`, `staging.stage` | `test_denial_never_constructs_skops_nodes`; formal `denied_loader_calls=0` | не доказывает безопасность всех skops graph |
| C1 обнаруживает изменение подписанного payload | `crypto.backend`, `consumer.consume` | E2–E5 в formal 78-trial matrix | ошибка backend отображается общим reason |
| C2 применяет consumer policy | `consumer.check_policy` | E6–E8; E7 dataset/source | policy и pinned key считаются защищёнными |
| Staging использует единый snapshot | `staging.stage` | E10 и race/path regression tests | общий механизм, не вклад policy |
| Подписант может солгать | `fixtures.prepare` E11 | E11 разрешён согласно ожиданию | это предел доверия, не обнаружение poisoning |
| Накладные расходы измерены на допустимых релизах | `measure.measure` | 540 raw rows, summary/CSV/SVG | один Fedora host, синтетика, descriptive only |
| False rejection для legitimate updates | trusted policies `update-1..3` | 0/30 в `legitimate-updates.jsonl` | три локальных release, не production drift |
| Exact source сохранён | `source_state` | commit `50304cd…`, tree `58ea1f36…` | Docker exact revision не исполнен |
| Архив не содержит private key | HANDOFF manifest и archive inspection | negative path/name scan | не аудит всей файловой системы пользователя |

Исторические evidence октября 19–20 для `80dc12d`, `c894df6` и dirty tree
`f23c98d…` сохранены, но не подменяют fresh formal/MEASURE от 31 октября.
