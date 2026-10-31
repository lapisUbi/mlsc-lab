# Checklist независимой проверки

Независимый review должен проверять не только зелёный pytest:

1. Проследить единственный путь `consume → stage → format/signature/policy → load`
   и найти любой source reread после gate.
2. Перепроверить ancestor/staging permissions, symlink/hardlink/FIFO/socket races,
   file/ZIP bounds и поведение при частичном копировании.
3. Проверить detached signature coverage, pinned-key source, backend error mapping
   и невозможность автоматически доверять `get_untrusted_types`.
4. Проверить provenance model/source identity, обратную совместимость старых
   schema v1 без optional `model_spec`, trusted policy provisioning и null commit.
5. Проверить независимость expectations E1–E11; E2 должен реально менять inference,
   E7 проходить C1, E10 не считаться policy gain, E11 не считаться detection.
6. Пересчитать несколько median/p95/spread и paired overhead напрямую из raw;
   проверить balanced schedule, denominator 30 и отсутствие attack-path timings
   в cost comparison.
7. Проверить fresh-process boundary и не называть её cold filesystem cache.
8. Инъецировать benign worker/backend timeout, malformed output и interrupted run;
   убедиться, что они становятся infrastructure failure, а не detection.
9. Проверить HANDOFF exclusions, manifest, exact release verification и разделение
   measured/source-final revisions.
10. Отдельно выполнить Docker mount/runtime review при появлении разрешения;
    исторический image не приписывать `50304cd…`.

Остаточные риски: trusted builder/key/policy и host/root compromise вне модели;
нет production key lifecycle, полного CPU/RSS sandbox, cross-machine reproduction,
dependency-compromise анализа и Docker evidence для точной измеряемой ревизии.
