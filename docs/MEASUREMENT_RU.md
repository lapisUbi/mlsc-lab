# Методика MEASURE

Этот документ описывает отдельный benchmark допустимых релизов. Сценарии атак
E1–E11 выполняются независимо через formal pilot и не используются как замена
измерения накладных расходов.

`scripts/measure` обучает на одном детерминированном CSV и одном input contract:

* малый `StandardScaler + LogisticRegression`;
* средний `StandardScaler + MLPClassifier(128, 128)`;
* большой `StandardScaler + MLPClassifier(256, 256)`.

Это реальные параметры обученных моделей, а не padding. Фактические размеры
записываются после сериализации. Каждый релиз подписывается существующим lab key,
а финальная доверенная policy разрешает все три release ID. Один и тот же релиз
проходит C0/C1/C2. Порядок моделей циклически сдвигается по repetition, а порядок
режимов для каждой модели независимо сдвигается по repetition и стабильному индексу
модели. В raw записываются `order_index`, `variant_position` и `mode_position`;
при 30 повторах каждый режим занимает каждую позицию ровно 10 раз для каждой модели.

Для каждой модели и режима отдельно записываются 30 warmed in-process вызовов и
30 запусков нового процесса. Время нового процесса включает startup/imports,
внутренний `consume` и выдачу JSON; оно не называется cold filesystem cache.
Перед warmed-серией выполняется один незаписываемый warm-up.

Фазы: descriptor-relative staging; формат/input/ZIP/type audit; объединённая
проверка подписи и целостности; C2 policy; load+inference; полный `consume`.
Границы записываются в `run.json`. Для каждой ячейки отчёт содержит count,
median, nearest-rank p95, min/max и spread. Парные разницы C1−C0 и C2−C0
считаются внутри одного repetition.

Дополнительно выполняются три последовательные trusted policy updates. Для
всех легитимных release/policy пар всегда сохраняется структурированный исход:
success, admission rejection или infrastructure failure. False rejections и
инфраструктурные ошибки считаются раздельно; общий и per-model denominator явные.
E10 остаётся общим staging control, E11 — границей доверия к подписанту; они не
учитываются как предотвращённые policy attacks.

Перед основным MEASURE приложенная formal-матрица допускается только если её status
`verified`, `formal_requested=true`, число строк равно плану, все ожидания совпали,
инфраструктурных ошибок и loader-вызовов при отказе нет, а source identity полностью
совпадает с измеряемой ревизией.

Команды требуют чистую записанную ревизию и существующую пару lab keys:

```sh
./scripts/measure --smoke
./scripts/measure --scenario-log results/raw/FORMAL_RUN/trials.jsonl
```

Smoke проверяет все три размера двумя повторами без warm-up. Основной запуск
сохраняет неизменяемые raw JSONL, config/environment snapshots, CSV, SVG, HTML и
машиночитаемую summary в уникальных каталогах. Результаты являются описательными
для одного локального хоста и синтетической задачи; статистическая значимость и
production throughput не заявляются.

## Исторический запуск 31 октября 2026 (ревизия 50304cd)

Измеряемая чистая ревизия: `50304cd497d264a4af3d209dc7f4b0582c277726`.
Formal E1–E11: 78/78 совпадений, 0 инфраструктурных ошибок, 28 admission
rejections и 0 вызовов loader при отказах. MEASURE: 540/540 performance rows,
по 30 наблюдений в каждой из 18 ячеек; legitimate updates: 0 false rejections
из 30 наблюдений для трёх release и трёх policy versions.

| Вариант | model.skops | warmed C0 median/p95 | warmed C1 median/p95 | warmed C2 median/p95 | fresh process C0/C1/C2 median |
|---|---:|---:|---:|---:|---:|
| small-logistic | 23 886 B | 0.023431 / 0.030485 s | 0.501163 / 0.558796 s | 0.510838 / 0.544914 s | 1.800195 / 2.337727 / 2.328251 s |
| medium-mlp | 354 693 B | 0.028865 / 0.039058 s | 0.513712 / 0.544120 s | 0.517243 / 0.596393 s | 1.794922 / 2.330343 / 2.337206 s |
| large-mlp | 1 167 749 B | 0.032364 / 0.035456 s | 0.512016 / 0.537267 s | 0.524708 / 0.542443 s | 1.797497 / 2.383728 / 2.358480 s |

Median парной разницы warmed C2−C0: 0.487328 / 0.487542 / 0.491312 s.
Основная наблюдаемая стоимость — combined signature/integrity backend; отдельного
времени подписи и hashing backend не предоставляет. Независимая read-only сверка
raw подтвердила 540 строк, 18 групп по 30 и median small/C0 `0.023431047 s`.

Evidence: `results/raw/measure-20261031T101257-f2950a681b55/`,
`results/reports/measure-20261031T101257-f2950a681b55/` и formal matrix
`results/raw/experiment-20261031T100823-206e7949c89a/`.

Независимый аудит после запуска подтвердил арифметику 540 строк, но выявил
методическое ограничение: одновременная ротация моделей и режимов оставляла для
каждой модели один и тот же порядок C0/C1/C2 во всех 30 повторениях. Кроме того,
старый report показывал общий denominator 0/30 в каждой строке модели, хотя реальные
per-model denominators были 15/10/5. Эти результаты сохранены как исторические и
не используются как окончательное evidence после исправления scheduler/reporting.

## Исправленный запуск 31 октября 2026

Измеряемая чистая ревизия:
`d8e3c37a45dfd62618ce41dfddeb505665a5e2b0`; tree SHA-256
`8b39e40b215733fd493bb11199a54529de6bf8c0e5a780f75282986496132027`.
Formal E1–E11: 78/78, 0 infrastructure failures, 28 admission rejections и
0 loader-вызовов при отказах. MEASURE: 540 уникальных observations, по 30 в
каждой из 18 model/mode/execution cells. Для каждой model/mode/execution позиции
распределены 10/10/10. Legitimate updates: общий 0/30 false rejections и 0 infra;
small/medium/large — 0/15, 0/10, 0/5.

| Вариант | model.skops | warmed C0 median/p95 | warmed C1 median/p95 | warmed C2 median/p95 | fresh process C0/C1/C2 median | warmed C2−C0 median |
|---|---:|---:|---:|---:|---:|---:|
| small-logistic | 23 886 B | 0.023375 / 0.024646 s | 0.492107 / 0.506055 s | 0.492822 / 0.515786 s | 1.748400 / 2.271780 / 2.251633 s | 0.469530 s |
| medium-mlp | 354 693 B | 0.028448 / 0.030930 s | 0.496344 / 0.520402 s | 0.504625 / 0.522594 s | 1.748366 / 2.283055 / 2.276236 s | 0.475724 s |
| large-mlp | 1 167 749 B | 0.031293 / 0.034480 s | 0.500333 / 0.517746 s | 0.507986 / 0.524102 s | 1.768729 / 2.293063 / 2.295118 s | 0.475411 s |

`signature_integrity` включает запуск subprocess `model-signing` и работу backend;
эти числа нельзя интерпретировать как время одной математической операции подписи.
Raw: `results/raw/measure-20261031T105453-120f289aa0b9/`; report:
`results/reports/measure-20261031T105453-120f289aa0b9/`; formal:
`results/raw/experiment-20261031T105043-ec8669716eec/`.
