# Решения и проверенные API

* Сохранён существующий пустой репозиторий `mlsc-lab/.git`; чужих файлов и
  коммитов при осмотре не было. Git author identity уже настроена пользователем.
* Выбран установленный Python 3.12.14 вместо системного 3.14.7. Все 59 пакетов и
  build tools закреплены версиями и hashes колёс. Повторный bootstrap проверен.
* `model-signing==1.1.1`, local-key backend, EC P-256 через cryptography. До
  интеграции выполнен отдельный временный sign/verify/tamper smoke:
  [реальный лог](../results/raw/backend-smoke/result.json). Коды: 0 / 0 / 1.
  Приватный временный ключ удалён вместе с TemporaryDirectory.
* Установленный `python -m model_signing sign key --help` требует `--private_key`,
  verify — `--public_key`; использованы именно эти имена. Аргументы передаются
  списком без shell, timeout 30 s. Нулевой returncode проверяется непосредственно;
  сообщение «succeeded» не является критерием. Неоднозначный отказ backend:
  SIGNATURE_OR_INTEGRITY_INVALID. Timeout/неизвестный сбой — инфраструктурная ошибка.
* Backend по умолчанию игнорирует Git-файлы. Явно передаются `--no-ignore-git-paths`
  и `--no-ignore_unsigned_files`; собственный closed-file-set validator действует
  независимо от backend. Проверяется и формат внутреннего подписанного statement.
* `skops==0.16.0`: проверены installed signatures (`results/raw/api-inspection.txt`).
  Для Pipeline(StandardScaler, LogisticRegression) дополнительные неизвестные типы
  не требуются: allowlist `TRUSTED_TYPES=()`. Выявленные unknown types никогда не
  передаются автоматически в trusted. ZIP проверяется по размерам/составу до аудита.
* Равенство предсказаний и вероятностей после сохранения проверяется на фиксированном
  запросе; StandardScaler обучается только на train после stratified split.
* SHA-256 в metadata — контроль идентичности, но не подпись. Подлинность обеспечивает
  model-signing. Косинус/Cosign fallback не понадобился, второй backend отсутствует.
* Report использует стандартную библиотеку; Markdown/HTML пояснения — markdown-it-py,
  уже входящий в lock как транзитивная зависимость. Метрики времени монотонные.
  Signature+integrity измеряется совместно с запуском backend; отдельные части
  недоступны. C0 signature/policy и C1 policy равны null. Старт интерпретатора
  worker не входит в total consume; backend subprocess входит в signature_integrity.
* Rootless Podman выбран после реальных ошибок доступа Docker. Системные группы,
  daemon socket, security settings не менялись. Привилегированные контейнеры,
  Docker socket и весь репозиторий не монтируются. Отсутствие .git в образе честно
  даёт code_commit=null для consumer; host training provenance сохраняется.

Официальные источники, проверенные перед интеграцией:
[model-signing](https://github.com/sigstore/model-transparency),
[skops persistence](https://skops.readthedocs.io/en/stable/persistence.html),
[skops release notes](https://skops.readthedocs.io/en/stable/changes.html),
[train_test_split](https://scikit-learn.org/stable/modules/generated/sklearn.model_selection.train_test_split.html),
[jsonschema](https://python-jsonschema.readthedocs.io/en/stable/validate/),
[Podman run](https://docs.podman.io/en/latest/markdown/podman-run.1.html).

Дополнительная фактическая диагностика: Docker Desktop удалось запустить штатной
командой `systemctl --user start docker-desktop`, без изменения групп/прав socket.
Загрузка пакетов внутри Docker VM была медленной, поэтому Dockerfile получает
отдельный context только из hash-verified wheels и устанавливает их offline.
Для Podman выбран COPY dependency context: bind mount зависимостей оказался
недоступен; настройки SELinux не ослаблялись. Compose tmpfs записан одной quoted
строкой: реальный запуск обнаружил, что unquoted YAML flow list разбивал параметры
на отдельные mount paths. Исправления подтверждены повторным исполнением.
Логи всех неудачных и успешных попыток сохранены в `results/raw/containers-*` и
`results/raw/compose-*`; они не учитываются как обнаруженные атаки.
