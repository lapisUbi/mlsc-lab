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
проходит C0/C1/C2; порядок моделей и режимов циклически балансируется.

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
всех легитимных release/policy пар считаются false rejections с явным denominator.
E10 остаётся общим staging control, E11 — границей доверия к подписанту; они не
учитываются как предотвращённые policy attacks.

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
