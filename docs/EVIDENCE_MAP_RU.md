# Карта доказательств

| Утверждение | Код | Тест/данные | Граница |
|---|---|---|---|
| Отказ происходит до десериализации | `consumer.consume`, `staging.stage` | `test_denial_never_constructs_skops_nodes`; formal `denied_loader_calls=0` | не доказывает безопасность всех skops graph |
| C1 обнаруживает изменение подписанного payload | `crypto.backend`, `consumer.consume` | E2–E5 в formal 78-trial matrix | ошибка backend отображается общим reason |
| C2 применяет consumer policy | `consumer.check_policy` | E6–E8; E7 dataset/source | policy и pinned key считаются защищёнными |
| Staging использует единый snapshot | `staging.stage` | E10 и race/path regression tests | общий механизм, не вклад policy |
| Подписант может солгать | `fixtures.prepare` E11 | E11 разрешён согласно ожиданию | это предел доверия, не обнаружение poisoning |
| Накладные расходы измерены на допустимых релизах | `measure.measure` | `measure-20261031T105453-120f289aa0b9`: 540 raw rows, summary/CSV/SVG | один Fedora host, синтетика, descriptive only |
| Порядок режимов сбалансирован внутри модели | `measure._schedule` | 54 model/mode/execution/position cells, count=10 в каждой | cyclic order, не randomization |
| False rejection для legitimate updates | trusted policies `update-1..3` | общий 0/30; per-model 0/15, 0/10, 0/5 | три локальных release, не production drift |
| Exact source сохранён | `source_state` | commit `d8e3c37…`, tree `8b39e40b…`; formal и MEASURE совпадают | Docker exact revision не исполнен |
| Архив не содержит private key | HANDOFF manifest и archive inspection | negative path/name/content scan нового архива | не аудит всей файловой системы пользователя |

Исторические evidence октября 19–20 и старый MEASURE `50304cd…` сохранены, но не
подменяют исправленные formal/MEASURE `d8e3c37…` от 31 октября.
