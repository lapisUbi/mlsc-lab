# Continuous Training для классификатора security logs

## Что реально автоматизировано

CT относится только к AIT-LDS DNS-классификатору. Регрессия Auto MPG по-прежнему
запускается вручную через `./mlsc workflow`, `./mlsc regression-ui` и
`./mlsc regression-check`.

Локальный пользовательский `systemd` timer ежедневно запускает `./mlsc ct-run`.
Первый запуск обучает `LogisticRegression` и `MLPClassifier`, записывает оба run
в локальный MLflow и продвигает настроенный `MLPClassifier`. Затем timer каждый
день повторно выполняет C2-проверку активного пакета. Полное переобучение
выполняется раз в 168 часов либо явно с `--force`.

`Persistent=true` означает: если плановое время пропущено из-за сна, timer
запустится после пробуждения, когда пользовательский systemd manager снова
доступен. Это не remote service: при выключенном компьютере обучение не идёт.
После длительного выключения или logout запуск произойдёт только после старта
user manager; linger намеренно не включается.

## Почему выбран локальный timer, а не GitHub cron

AIT archive, локальный MLflow, signing key и активный release находятся на этом
компьютере. GitHub-hosted runner эфемерен: после job его диск исчезает. Настоящий
cloud CT потребовал бы отдельное artifact storage, Registry и постоянный signing
secret/KMS. Они не создаются скрыто. Существующий GitHub Actions остаётся test и
ephemeral-key security smoke, а не production training scheduler.

## Граница доверия

Однократный `ct-init` отдельно создаёт:

- signer private key в `.local/continuous-training/signer/private.pem` с mode
  `0600`;
- consumer public key и trust record в
  `.local/continuous-training/consumer/`;
- pins для model ID, builder ID, официального AIT archive digest, CT config и
  source tree digest.

Timer не создаёт новый доверенный ключ и не меняет trust автоматически. Candidate
упаковывается, подписывается signer key, затем существующий C2 gate проверяет
подпись, точные bytes и policy до `skops.load`. Активный pointer изменяется
атомарно только после успешной проверки. При подмене или ином admission rejection
предыдущий принятый release остаётся активным.

Это защищает от подмены после подписи и от несовпадения policy. Это **не**
защищает от скомпрометированного доверенного builder: он может подписать poisoned
weights с разрешёнными claims.

После изменения и отдельного review исходников оператор может явно обновить
только pins source/config командой `./mlsc ct-init --refresh-trust`. Команда не
разрешает сменить model ID, builder ID, public key или digest набора данных. Это
не автоматическое расширение доверия: запускать её следует только после проверки
конкретной ревизии.

## Первичная настройка

```sh
cd /home/lapis/Documents/Universität/Diploma/mlsc-lab
./mlsc setup
./mlsc ct-init
./mlsc ct-run --force
./mlsc ct-predict
./mlsc ct-schedule-install
./mlsc ct-status
./mlsc ct-serve
```

`ct-schedule-install` устанавливает только два user unit:

- `~/.config/systemd/user/mlsc-ct.service`;
- `~/.config/systemd/user/mlsc-ct.timer`.

Он не использует root/sudo, не включает linger и не меняет системные security
settings. Фактический статус проверяется по полям `enabled`, `active` и `next` в
`./mlsc ct-status`.

## Что происходит в одном CT cycle

1. Берётся exclusive lock: параллельный scheduler run не начинает второе обучение.
2. Проверяются consumer trust, key pair, CT config и официальный AIT acquisition.
3. Если 168 часов ещё не прошли, активный release всё равно повторно проходит C2;
   результат `not_due` записывается в `last-run.json`.
4. При наступлении срока создаётся новый `ct-*` run и новый каталог; старые
   evidence не перезаписываются.
5. Из AIT DNS logs заново строится воспроизводимая group-separated выборка.
6. Обучаются оба согласованных классификатора; preprocessing fit только на train.
7. Candidate должен пройти минимальный `f1_attack >= 0.95`.
8. Candidate пакуется и подписывается отдельным CT signer key.
9. Consumer C2 проверяет signed bundle и загружает ту же staged-копию.
10. Оба training run и admission outcome пишутся в эксперимент
    `mlsc-lab-continuous-training` локального MLflow.
11. Только после успеха атомарно меняется `consumer/active.json`.

## Доставка в работающий consumer

```sh
./mlsc ct-serve
# http://127.0.0.1:8768
```

Это отдельный loopback-only учебный сервис для CT, а не прежний fixture-based
`./mlsc serve`. Он раз в две секунды читает атомарный `consumer/active.json`.
При изменении pointer сервис не доверяет указанному в нём ключу: используется
только заранее настроенный `.local/continuous-training/consumer/public.pem`, чей
digest закреплён в trust record. Candidate копируется в новый private staging,
проходит C2 и дополнительные pins CT (model, builder, source, archive dataset,
algorithm, release ID/digest), после чего загружается из той же staged-копии.
Только затем ссылка на модель в памяти меняется под lock.

Если подпись, policy, pointer или инфраструктура дают ошибку, последняя успешно
проверенная модель остаётся в памяти и продолжает отвечать. События доставки
пишутся в `results/continuous-training/serving/delivery-events.jsonl`.
Предсказания показывают release ID/digest реально активной версии; новая
криптографическая проверка на каждый prediction не выполняется.

Это лабораторная реализация, не production deployment: один локальный процесс,
polling вместо registry/event bus, нет HA, rollout/canary, remote artifact store,
KMS, аутентификации клиентов или внешнего alerting. Если процесс выключен, он
применит последнее обновление только при следующем запуске.

## Наглядная демонстрация

Положительный и повторный пути:

```sh
./mlsc ct-run --force     # реально переобучить и активировать
./mlsc ct-run             # not_due + повторная C2-проверка активной версии
./mlsc ct-predict         # C2 при старте процесса, затем prediction
./mlsc mlflow             # http://127.0.0.1:5000
```

Контролируемая подмена:

```sh
./mlsc ct-status > /tmp/ct-before.json
./mlsc ct-run --force --simulate-tamper
echo $?                   # 2: admission_rejection
./mlsc ct-status > /tmp/ct-after.json
./mlsc ct-predict         # предыдущая принятая модель продолжает работать
```

`--simulate-tamper` никогда не используется timer. Он заменяет `model.skops`
после подписи другой безопасно обученной моделью и нужен только для лабораторной
negative-path демонстрации. Успех защиты засчитывается только при
`admission_rejection / SIGNATURE_OR_INTEGRITY_INVALID`, а не при infrastructure
failure.

Более наглядное измерение на одном и том же holdout:

```sh
./mlsc ct-attack-demo
```

Команда создаёт HTML и JSON в `results/continuous-training/classifier-attack-demo-*`.
Она безопасно изменяет веса копии уже известного классификатора так, чтобы тот
предсказывал класс 0, и измеряет фактическое число пропущенных attack-строк.
Режим C0 действительно загружает эту подменённую копию; C2 над теми же bytes
обязан вернуть `SIGNATURE_OR_INTEGRITY_INVALID` до loader. В protected path
остаётся предыдущая принятая модель, а predictions подменённой модели относятся
только к явно учебному C0. Надпись «ML system is hacked» в отчёте — сценарный
ярлык интерфейса, не текстовый вывод модели. Это post-signature substitution, а
не poisoned training и не атака доверенного signer.

## Наблюдаемость

- `.local/continuous-training/last-run.json` — последний scheduled check;
- `.local/continuous-training/consumer/active.json` — принятая версия;
- `results/continuous-training/serving/delivery-events.jsonl` — попытки доставки в работающий consumer;
- `results/continuous-training/ct-*/manifest.json` — immutable run evidence;
- `.local/mlflow/mlflow.db` — training runs, metrics и admission tags;
- `journalctl --user -u mlsc-ct.service` — scheduler logs;
- `systemctl --user list-timers mlsc-ct.timer` — следующий запуск.

## Ограничения

- AIT-LDS — синтетический testbed, не production SIEM.
- Новый dataset digest или изменение source/config требует явного пересмотра
  consumer trust; scheduler не расширяет allowlist автоматически.
- Нет внешнего Registry, remote artifact store, KMS/HSM и drift monitor.
- Timer автоматизирован только на этой Linux-машине и только пока доступен user
  systemd manager.
- Ранее доставленное DOCX/PDF-руководство описывает состояние до этой реализации;
  данный файл является отдельным актуальным дополнением.
